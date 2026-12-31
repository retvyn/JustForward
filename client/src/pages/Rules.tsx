import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useLocation, useSearch } from "wouter";
import { ArrowCounterClockwiseIcon, ArrowLineDownIcon, ArrowLineUpIcon, ArrowRightIcon, ArrowsLeftRightIcon, CaretDownIcon, CaretRightIcon, CheckCircleIcon, CheckIcon, ClipboardTextIcon, CopyIcon, DownloadSimpleIcon, FunnelIcon, GitBranchIcon, GraphIcon, GridFourIcon, HardDrivesIcon, InfoIcon, LightningIcon, PauseIcon, PencilSimpleIcon, PlayIcon, PlusIcon, PulseIcon, ShieldIcon, ShuffleIcon, SpinnerGapIcon, StackIcon, StethoscopeIcon, TrashIcon, UploadSimpleIcon, WarningCircleIcon, XCircleIcon } from "@phosphor-icons/react";
import { getFormatLocale, t, useLanguage } from "@/i18n";
import { translateErrorNotificationText } from "@/i18n/messages";
import { useAuth } from "@/_core/hooks/useAuth";
import AnimatedStatValue from "@/components/AnimatedStatValue";
import DatePickerInput, { formatDateInputValue, parseDateInputValue } from "@/components/DatePickerInput";
import { LatencyRating } from "@/components/LatencyRating";
import type { LinkTestPlannedSegment } from "@/components/LinkTestLatencySummary";
import ListSettings from "@/components/ListSettings";
import { PersistentPagination, usePersistentPageRequest, useServerPagination } from "@/components/PersistentPagination";
import { RuleBatchHostSummary } from "@/components/rules/RuleBatchHostSummary";
import { SelfTestDialog, TcpingDetailDialog } from "@/components/rules/RuleProbeDialogs";
import { SortableDragHandle, SortableItem, SortableReorderContext, useOptimisticSortableOrder, useSortableReorder } from "@/components/SortableDragHandle";
import { Badge, Button, Card, CardContent, Checkbox, useConfirmDialog, Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DropdownMenu, DropdownMenuContent, DropdownMenuTrigger, IconMorph, IconSwitch, Input, Textarea, Label, Popover, PopoverContent, PopoverTrigger, Progress, Select, SelectContent, SelectItem, SelectTrigger, SelectValue, SlidingTabsList, type SlidingTabItem, OptimisticSwitch, Switch, Table, TableBody, TableCell, TableHead, TableRow, Tabs } from "@/components/ui";
import UserSelect, { ruleOwnerOptionIds } from "@/components/UserSelect";
import { useAutoFitTableColumns } from "@/hooks/useAutoFitTableColumns";
import { useIsMobile } from "@/hooks/useMobile";
import { useRuleTableLayout } from "@/hooks/usePersistedTableLayout";
import { useUrlTab } from "@/hooks/useUrlTab";
import { downloadTextFile } from "@/lib/fileDownload";
import { formatBytesTabular as formatBytes, formatIecBytes } from "@/lib/formatBytes";
import { preferLastKnownForwardRuleVisualStatus, resolveForwardRuleVisualStatus } from "@/lib/forwardRuleStatus";
import { addHostNodeMeta, addNodeMetaAliases, addTunnelHostNodeMeta, findHostByAddress, hostDisplayName, hostNodeMeta, targetGeoNodeMeta } from "@/lib/linkTestNodeMeta";
import { toast } from "@/lib/localizedToast";
import { DataSectionLoading, DialogActions, Field, HostViewSelect, MobileFilterToggle, mobileFilterPanelClass, PageHeader, QueryErrorCard, ResizableColGroup, ResizableTableHeader, SearchInput, SpinButton, tableLayoutStyle, TipIconButton, useCopyState, WarningBanner, WithTip } from "@/lib/pagePrimitives";
import { adaptivePollingInterval, pollingInterval } from "@/lib/queryPolicy";
import { getRuleBatchEntryHosts, matchesRuleBatchHost, ruleBatchHostLabel, ruleBatchHostOptions } from "@/lib/ruleBatchHosts";
import { buildStableRuleProbeMap, clearRuleProbeCache, clearRuleStatusSnapshots, hasRuleProbeAfterInvalidation, readRuleStatusSnapshots, updateRuleProbeCache, writeRuleStatusSnapshots, type RuleVisualStatusSnapshot } from "@/lib/ruleStatusCache";
import { formatAddressWithPort, isValidRuleTargetHost as isValidTargetHost } from "@/lib/ruleTargetAddress";
import { submitRuleTask } from "@/lib/ruleTaskTracker";
import { RULE_TRANSFER_MAX_FILE_SIZE, parseFluxRuleTransferText, serializeFluxRuleTransferText, type FluxRuleTransferEntry } from "@/lib/ruleTransfer";
import { trpc } from "@/lib/trpc";
import { getTunnelExitNames, getTunnelHopIds, getTunnelRouteText, tunnelHopHostName } from "@/lib/tunnelDisplay";
import { cn } from "@/lib/utils";
import { EMPTY_RULE_CATEGORY_COUNTS, RULE_CATEGORIES, RULE_CATEGORY_STORAGE_KEY, RULE_FILTER_RESOURCE_STORAGE_KEY, applyBatchSelection, buildIdMap, buildLinkAvailabilityIndex, clearRuleTrafficStatCaches, formatRuleRemoteAddressesText, getDesktopRuleTypeLabels, getStoredRuleGroupCollapsed, getStoredRulePageSize, getStoredRuleViewMode, getStoredString, isForwardRuleVisibleByFilters, isTunnelRuleProtocolSupported, isValidPort, localizePortPolicyRangeText, normalizePositiveRuleNumber, normalizeRuleCategoryCounts, normalizeRuleForwardType, normalizeRuleProtocol, normalizeRuleResourceFilter, parseRemoteAddressesInput, parseRuleFailoverTargets, parseRuleResourceFilter, readCachedRuleCategoryCounts, resolveAllowedForwardTypes, resolveEditRuleRouteState, resolveResetTrafficAffectedRuleIds, ruleFilterStorageKey, sanitizeRuleTransferFilePart, storeRuleGroupCollapsed, storeRulePageSize, storeRuleViewMode, storeString, tunnelRuleForwardType, writeCachedRuleCategoryCounts, type BatchSelectionAction, type RuleCategory, type RuleCategoryCounts, type RuleFilterState, type RuleGroupCollapsedState, type RuleGroupType, type RulePageSize, type RuleProtocol, type RuleResourceFilter, type RuleTransferScopeType, type RuleViewMode } from "@/lib/viewModelIndex";
import { parseRuleFailoverTargetsStrict, FORWARD_PROTOCOL_LABELS, FORWARD_TYPE_LABELS, TUNNEL_PROTOCOLS, formatForwardRuleProtocol, getTunnelEngineByMode, isAdminManagedRule, isJustForwardTunnelProtocol, isLoadBalanceStrategySupported, isRealmTunnelProtocol, isTunnelRuleMultiTargetIpHashUnsupported, normalizeForwardProtocolSettings, normalizeJustForwardTcpMode, ruleTrafficUsed, type ForwardProtocolKey, type ForwardType, type JustForwardTcpMode, type RuleTrafficMode, type TunnelEngine } from "@shared/forwardTypes";
import { forwardGroupRouteMembers } from "@shared/forwardGroup";
import { isUdpOnlyProtocol } from "@shared/diagnostics";
import type { RuleTableColumnId } from "@shared/tableLayout";
import type { RuleTaskAction, RuleTaskResult } from "@shared/agentDtos";
import { formatTrafficMultiplier } from "@shared/trafficMultiplier";

type RuleLimitsFormValue = { speed: string; quota: string; mode: RuleTrafficMode; createdDate: string; createdTime: string; expiresDate: string; expiresTime: string; quotaUsedIn: number | null; quotaUsedOut: number | null };
type RuleRouteMode = "local" | "tunnel" | "chain" | "group";
type FailoverStrategy = "fallback" | "round_robin" | "random" | "ip_hash" | "latency";
type BatchMode = "operate" | "copy" | "edit";
type EntryAddressFamily = "ipv4" | "ipv6" | "hostname" | "unknown";
type EntryAddress = { label: string; value: string };
type LiteralFamily = "ipv4" | "ipv6";
type RuleFormData = { limits: RuleLimitsFormValue; hostId: number | null; name: string; routeMode: RuleRouteMode; forwardType: ForwardType; justforwardTcpMode: JustForwardTcpMode; protocol: RuleProtocol; tunnelId: number | null; forwardGroupId: number | null; sourcePort: number; targetIp: string; targetPort: number; remoteAddressesText: string; failoverEnabled: boolean; failoverStrategy: FailoverStrategy; failoverSeconds: number; recoverSeconds: number; autoFailback: boolean; udpExpectReply: boolean };
type BatchEditFormData = Pick<RuleFormData, "routeMode" | "forwardType" | "tunnelId" | "forwardGroupId" | "targetIp" | "targetPort">;
type FluxImportLineResult = { lineNumber: number; line: string; success: boolean; message: string };
type RuleSortableState = { itemProps: any; handleProps: any; isDragging: boolean; isDropTarget: boolean };
type BatchOpResult<T, R> = { item: T; status: "fulfilled"; value: R } | { item: T; status: "rejected"; reason: unknown };

const MAX_BATCH_SEL = 500, PAGE_SIZE_OPTS: RulePageSize[] = [12, 24, 36, 48], BATCH_MODES: readonly BatchMode[] = ["operate", "copy", "edit"];
const BATCH_STAGES = { copy: ["selectRules", "configureTarget", "confirm"], edit: ["selectRules", "editRules"], operate: ["operate"] } as const;
const GOST_MODES = new Set(["tls", "wss", "tcp", "mtls", "mwss", "mtcp", "realm_tls", "realm_wss", "realm_ws", "realm_tcp", "jf_sockmap", "jf_tc_l4"]);
const SORT_RANK = new Map<RuleTransferScopeType, number>([["local", 0], ["tunnel", 1], ["chain", 2], ["group", 3]]);
const AVAIL_DOT: Record<string, string> = { available: "bg-[#297a3a] dark:bg-[#3dd68c]", degraded: "bg-muted-foreground", pending: "bg-foreground/60", unavailable: "bg-destructive", disabled: "bg-muted-foreground/35" };
const GREEN_PILL_CLS = "border-[#297a3a]/30 bg-[#297a3a]/8 text-[var(--ink-terminal)] dark:border-[#3dd68c]/30 dark:bg-[#3dd68c]/10";
const CHECK_ROW_CLS = (c: boolean) => cn("flex cursor-pointer items-start gap-3 rounded-[4px] bg-clip-padding p-2 transition-[background-color,box-shadow] duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none hover:bg-secondary/70", c ? "bg-secondary/70 [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--foreground)_28%,transparent)]" : "bg-card [box-shadow:var(--geist-shadow-subtle-2)]");
const VISUAL_STYLE = {
  running: { dot: "bg-[#297a3a] dark:bg-[#3dd68c]", tableDot: "bg-[#297a3a] dark:bg-[#3dd68c]", pill: GREEN_PILL_CLS },
  error: { dot: "bg-destructive", tableDot: "bg-destructive", pill: "border-destructive/30 bg-destructive/8 text-destructive" },
  pending: { dot: "bg-foreground/60", tableDot: "bg-foreground/60", pill: "border-border bg-secondary text-foreground" },
  disabled: { dot: "bg-muted-foreground/35", tableDot: "bg-muted-foreground/45", pill: "border-border bg-secondary/60 text-muted-foreground" },
} as const;
const BATCH_OPS = [["enable", "启用", PlayIcon], ["pause", "暂停", PauseIcon], ["restart", "重启", ArrowCounterClockwiseIcon]] as const;
const BASE_GOST = { gostMode: "direct" as const, gostRelayHost: null, gostRelayPort: null };
const SWITCH_HIT_CLS = "after:content-[''] after:absolute after:-inset-y-2 after:inset-x-0 [@media(pointer:coarse)]:after:-inset-y-3 [@media(pointer:coarse)]:after:-inset-x-2";
const timeText = (d: Date) => [d.getHours(), d.getMinutes(), d.getSeconds()].map((n) => String(n).padStart(2, "0")).join(":");
const newRuleLimitsForm = (r?: any): RuleLimitsFormValue => {
  const c = r?.createdAt ? new Date(r.createdAt) : new Date(), e = r?.expiresAt ? new Date(r.expiresAt) : null;
  return { speed: String(r?.rateLimitMbps || ""), quota: r?.trafficLimit ? String(r.trafficLimit / 1024 ** 3) : "", mode: r?.trafficMode === "outbound" || r?.trafficMode === "max" ? r.trafficMode : "both", createdDate: formatDateInputValue(c), createdTime: timeText(c), expiresDate: e ? formatDateInputValue(e) : "", expiresTime: e ? timeText(e) : "23:59:59", quotaUsedIn: r?.quotaUsedIn == null ? null : Number(r.quotaUsedIn), quotaUsedOut: r?.quotaUsedOut == null ? null : Number(r.quotaUsedOut) };
};
function ruleLimitsPayload(v: RuleLimitsFormValue) {
  const speed = Number(v.speed || 0), quota = Number(v.quota || 0);
  if (!Number.isInteger(speed) || speed < 0 || speed > 1_000_000 || !Number.isFinite(quota) || quota < 0 || quota * 1024 ** 3 > Number.MAX_SAFE_INTEGER) throw new Error(t("请输入有效的限速和流量额度"));
  const parseTs = (d: string, tm: string) => { const res = parseDateInputValue(d); if (!res || !/^\d{2}:\d{2}(:\d{2})?$/.test(tm)) throw new Error(t("请选择有效的日期和时间")); const [h, m, s = 0] = tm.split(":").map(Number); if (h > 23 || m > 59 || s > 59) throw new Error(t("请选择有效的日期和时间")); res.setHours(h, m, s, 0); return res; };
  const createdAt = parseTs(v.createdDate, v.createdTime), expiresAt = v.expiresDate ? parseTs(v.expiresDate, v.expiresTime) : null;
  if (expiresAt && expiresAt <= createdAt) throw new Error(t("到期时间必须晚于创建时间"));
  return { rateLimitMbps: speed, trafficLimit: Math.max(quota > 0 ? 1 : 0, Math.round(quota * 1024 ** 3)), trafficMode: v.mode, createdAt, expiresAt };
}
function RuleLimitsForm({ value, onChange }: { value: RuleLimitsFormValue; onChange: (value: RuleLimitsFormValue) => void }) {
  const patch = (d: Partial<RuleLimitsFormValue>) => onChange({ ...value, ...d });
  return <details className="pearl-disclosure border-t border-border pt-3">
    <summary className="flex min-h-8 cursor-pointer items-center justify-between gap-3 text-sm font-medium [@media(pointer:coarse)]:min-h-11"><span className="[text-box:trim-both_cap_alphabetic]">{t("限额与有效期")}</span><CaretDownIcon aria-hidden="true" className="pearl-disclosure-chevron h-4 w-4 shrink-0 text-muted-foreground" /></summary>
    <div className="mt-3 space-y-4">
      {value.quotaUsedIn !== null && <p className="font-mono text-xs tabular-nums text-muted-foreground">{t("已用额度：{0} 字节", [ruleTrafficUsed(value.mode, value.quotaUsedIn || 0, value.quotaUsedOut || 0).toLocaleString()])}</p>}
      <div className="grid min-w-0 grid-cols-2 gap-3 [&>*]:min-w-0">
        <Field label={t("速度限制 (Mbps)")}><Input type="number" min="0" max="1000000" step="1" className="font-mono tabular-nums" value={value.speed} placeholder="0" onChange={(e) => patch({ speed: e.target.value })} /></Field>
        <Field label={t("流量额度 (GiB)")}><Input type="number" min="0" step="any" className="font-mono tabular-nums" value={value.quota} placeholder="0" onChange={(e) => patch({ quota: e.target.value })} /></Field>
      </div>
      <Field label={t("流量计算方式")}><Select value={value.mode} onValueChange={(mode) => patch({ mode: mode as RuleTrafficMode })}><SelectTrigger className="w-full"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="outbound">{t("单向（仅出向）")}</SelectItem><SelectItem value="both">{t("双向合计")}</SelectItem><SelectItem value="max">{t("取最大值")}</SelectItem></SelectContent></Select></Field>
      <div className="grid min-w-0 grid-cols-[repeat(auto-fit,minmax(min(100%,9rem),1fr))] gap-3 [&>*]:min-w-0">
        {([["创建时间", "createdDate", "createdTime", undefined, false], ["到期时间", "expiresDate", "expiresTime", t("不限制"), !value.expiresDate]] as const).map(([label, dk, tk, ph, dis]) => (
          <Field key={dk} label={t(label)}><div className="space-y-2"><DatePickerInput value={value[dk]} placeholder={ph} onChange={(v) => patch({ [dk]: v })} /><Input aria-label={t(label)} type="time" step="1" className="font-mono tabular-nums" disabled={dis} value={value[tk]} onChange={(e) => patch({ [tk]: e.target.value })} /></div></Field>
        ))}
      </div>
    </div>
  </details>;
}
const defaultForm: RuleFormData = { limits: newRuleLimitsForm(), hostId: null, name: "", routeMode: "local", forwardType: "iptables", justforwardTcpMode: "sockmap", protocol: "both", tunnelId: null, forwardGroupId: null, sourcePort: 0, targetIp: "", targetPort: 0, remoteAddressesText: "", failoverEnabled: false, failoverStrategy: "fallback", failoverSeconds: 60, recoverSeconds: 120, autoFailback: true, udpExpectReply: false };

const batchErr = (r: unknown) => (r instanceof Error ? r.message : String(r || t("未知错误")));
const isGroupBackedMode = (m: RuleRouteMode, fgId?: number | null) => m === "chain" || m === "group" || (m === "local" && Number(fgId || 0) > 0);
const normFailover = (v: unknown): FailoverStrategy => (v === "round_robin" || v === "random" || v === "ip_hash" || v === "fallback" || v === "latency" ? v : "fallback");
const updateSelIds = (prev: number[], action: BatchSelectionAction) => { const next = applyBatchSelection(new Set(prev), action); return next.size === prev.length && prev.every((id) => next.has(id)) ? prev : Array.from(next); };
const selectPageIds = (cur: readonly number[], pageIds: readonly number[]) => {
  const next = Array.from(new Set(cur.map(Number).filter((id) => Number.isInteger(id) && id > 0))), seen = new Set(next); let capped = false;
  for (const raw of pageIds) { const id = Number(raw); if (!Number.isInteger(id) || id <= 0 || seen.has(id)) continue; if (next.length >= MAX_BATCH_SEL) { capped = true; break; } seen.add(id); next.push(id); }
  return { ids: next, capped };
};
const availLabel = (s: string | undefined, fb?: string) => (s === "available" ? t("可用") : s === "degraded" ? t("部分可用") : s === "pending" ? t("等待检测") : s === "unavailable" ? t("不可用") : fb || t("已停用"));
const normAddrKey = (v: unknown) => String(v || "").trim().replace(/^\[/, "").replace(/\]$/, "").toLowerCase();
const addressFamily = (v: unknown): EntryAddressFamily => {
  let s = String(v || "").trim().replace(/^tcp:\/\//i, "").trim();
  if (s.startsWith("[") && s.includes("]")) s = s.slice(1, s.indexOf("]")).trim();
  if (!s) return "unknown";
  const ps = s.split("."); if (ps.length === 4 && ps.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) return "ipv4";
  const nz = s.replace(/%.+$/, ""); if (nz.includes(":") && /^[0-9a-f:.]+$/i.test(nz)) return "ipv6";
  return /^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$/i.test(s) ? "hostname" : "unknown";
};
const appendIpv6 = <T extends EntryAddress>(entries: readonly T[], cands: readonly T[]): T[] => {
  const rows = entries.slice(), seen = new Set(rows.map((e) => e.value.trim()));
  for (const e of cands) { const v = e.value.trim(); if (addressFamily(v) === "ipv6" && !seen.has(v)) { seen.add(v); rows.push({ ...e, value: v }); } }
  return rows;
};
const filterDisplayEntries = <T extends EntryAddress>(entries: readonly T[], includeIpv6 = false): T[] => {
  if (includeIpv6) return entries.slice();
  return entries.some((e) => { const f = addressFamily(e.value); return f === "ipv4" || f === "hostname"; }) ? entries.filter((e) => addressFamily(e.value) !== "ipv6") : entries.slice();
};
const pushUniqueAddr = (rows: EntryAddress[], label: string, v: unknown) => { const s = String(v || "").trim(); if (s && !rows.some((r) => r.value === s)) rows.push({ label, value: s }); };
const hostDdns = (h: any) => (h?.ddnsEnabled ? String(h?.ddnsDomain || "").trim() : "");
const hostIp = (h: any, v6: boolean) => { const v = String((v6 ? h?.ipv6 : h?.ipv4) || "").trim(); if (v) return v; const ip = String(h?.ip || "").trim(); return ip && ip.includes(":") === v6 ? ip : ""; };
export function getHostEntryAddresses(h: any): EntryAddress[] {
  const rows: EntryAddress[] = [], manual = String(h?.entryIp || "").trim(), ddns = hostDdns(h), v4 = hostIp(h, false), v6 = hostIp(h, true), isDom = addressFamily(manual) === "hostname";
  if (manual && isDom) pushUniqueAddr(rows, "自定义", manual);
  if (ddns) pushUniqueAddr(rows, "DDNS", ddns);
  if (manual && !isDom) pushUniqueAddr(rows, "入口", manual);
  if (!manual && !ddns) pushUniqueAddr(rows, v4 ? "IPv4" : v6 ? "IPv6" : "IP", v4 || v6 || h?.ip);
  if (v6) pushUniqueAddr(rows, "IPv6", v6);
  return rows;
}
const normFgMode = (g: any) => { const m = String(g?.groupMode || "failover"); return m === "port" || m === "chain" || m === "entry" || m === "exit" ? m : "failover"; };
const isChainGroup = (g: any) => normFgMode(g) === "chain";
const fgRouteLabel = (g: any) => { const m = normFgMode(g); return m === "port" ? t("端口转发") : m === "chain" ? t("转发链") : t("转发组"); };
const fgKindLabel = (g: any) => { const m = normFgMode(g); return m === "port" ? t("端口转发") : m === "chain" ? t("转发链") : m === "entry" ? t("入口组") : m === "exit" ? t("出口组") : g?.groupType === "tunnel" ? t("隧道组") : t("主机组"); };
const ruleFgKind = (r: any, fgById: Map<number, any>): "local" | "chain" | "group" | null => { const gid = Number(r?.forwardGroupId || 0); if (!gid) return null; const m = normFgMode(fgById.get(gid)); return m === "port" ? "local" : m === "chain" ? "chain" : "group"; };
const isTunRule = (r: any) => (r?.forwardType === "gost" || r?.forwardType === "realm") && Number(r?.tunnelId || 0) > 0;
const getRuleCat = (r: any, fgById: Map<number, any>): Exclude<RuleCategory, "all"> => ruleFgKind(r, fgById) ?? (isTunRule(r) ? "tunnel" : "local");
const isGostMbTun = (tun: any) => GOST_MODES.has(String(tun?.mode || "").toLowerCase());
const isFgMbTunSupported = (g: any, tById: Map<number, any>) => { if (!g || isChainGroup(g) || String(g?.groupType || "") !== "tunnel") return false; const ms = (Array.isArray(g.members) ? g.members : []).filter((m: any) => m?.isEnabled !== false && Number(m?.tunnelId || 0) > 0); return ms.length > 0 && ms.every((m: any) => isGostMbTun(tById.get(Number(m.tunnelId)))); };
const fgForwardType = (g: any, fb: ForwardType | undefined = "iptables"): ForwardType => (!g ? (fb || "iptables") : !isChainGroup(g) && String(g?.groupType || "") === "tunnel" ? "gost" : normalizeRuleForwardType(g?.forwardType || fb));
const routePrompt = (m: RuleRouteMode) => t(m === "local" ? "请选择端口转发" : m === "chain" ? "请选择转发链" : "请选择转发组");
const routeUseLabel = (m: RuleRouteMode, legacy = false) => t(m === "local" ? (legacy ? "迁移到新版端口转发" : "使用端口转发") : m === "chain" ? "使用转发链" : "使用转发组");
const getTunDisp = (tun: any) => { const m = String(tun?.mode || "").toLowerCase(); return isJustForwardTunnelProtocol(m) ? { shortLabel: "JustForward", badgeLabel: t("隧道 / JustForward") } : isRealmTunnelProtocol(m) ? { shortLabel: `Realm · ${m.replace(/^realm_/, "").toUpperCase()}`, badgeLabel: t("隧道 / Realm") } : GOST_MODES.has(m) ? { shortLabel: `GOST · ${m.toUpperCase()}`, badgeLabel: t("隧道 / GOST") } : { shortLabel: m ? m.toUpperCase() : t("隧道"), badgeLabel: m ? t("隧道 / {0}", [m.toUpperCase()]) : t("隧道") }; };
const enabledHostMembers = (g: any) => [...(g?.members || [])].filter((m: any) => m?.memberType !== "tunnel" && m?.isEnabled !== false && Number(m?.hostId || 0) > 0).sort((a: any, b: any) => Number(a.priority || 0) - Number(b.priority || 0));
const famLabel = (f: EntryAddressFamily) => (f === "ipv4" ? "IPv4" : f === "ipv6" ? "IPv6" : f === "hostname" ? t("域名") : t("未知协议族"));
const litFamSet = (v: unknown) => { const s = new Set<LiteralFamily>(), f = addressFamily(v); if (f === "ipv4" || f === "ipv6") s.add(f); return s; };
const hostEntryFams = (h: any) => {
  const manual = String(h?.entryIp || "").trim(); if (manual) return litFamSet(manual);
  if (hostDdns(h)) {
    const s = new Set<LiteralFamily>(), v = String(h?.ddnsIpVersion || "").trim().toLowerCase(), r = String(h?.ddnsRecordType || "").trim().toUpperCase();
    if (v === "both" || r === "BOTH") { s.add("ipv4"); s.add("ipv6"); } else if (v === "ipv6" || r === "AAAA") s.add("ipv6"); else if (v === "ipv4" || r === "A") s.add("ipv4");
    return s;
  }
  return litFamSet(hostIp(h, false) || hostIp(h, true) || h?.ip);
};
function kernelFamWarn(tool: string, from: string, src: Set<LiteralFamily>, target: string, tf: EntryAddressFamily) {
  if (tf !== "ipv4" && tf !== "ipv6") return null;
  const fs = Array.from(src); if (!fs.length) return null;
  if (!fs.includes(tf)) return t("{0} 属于内核 NAT/防火墙规则，不能把 {1} 入口直接转成 {2} 目标；{3} 到 {4} 需要改用 realm/socat/gost 等用户态转发，或把两端统一到同一协议族。", [tool, famLabel(fs[0]), famLabel(tf), from, target]);
  const other = fs.length > 1 ? fs.find((f) => f !== tf) : null;
  return other ? t("{0} 属于内核 NAT/防火墙规则，{1} 同时暴露 IPv4/IPv6，但 {2} 只明确为 {3}；使用 {4} 入口访问时可能不通，跨 IPv4/IPv6 建议改用用户态转发。", [tool, from, target, famLabel(tf), famLabel(other)]) : null;
}
function buildKernelWarning(rule: any, host: any, group: any, hostById: Map<number, any>, fgById: Map<number, any>) {
  const ft = String(rule?.forwardType || "").trim().toLowerCase();
  if (ft !== "iptables" && ft !== "nftables") return null;
  const g = group || (Number(rule?.forwardGroupId || 0) > 0 ? fgById.get(Number(rule.forwardGroupId)) : null), tool = FORWARD_TYPE_LABELS[ft as ForwardType] || ft;
  const getH = (id: unknown) => (Number(id || 0) > 0 ? hostById.get(Number(id)) || null : null);
  const hName = (h: any, fb: string) => String(h?.name || fb).trim(), hEntry = (h: any, tpl: string, id: unknown) => t("{0} 入口", [hName(h, t(tpl, [Number(id || 0) || ""]))]);
  const connOf = (m: any, h: any) => { const s = String(m?.connectHost || "").trim(); return s && (s === String(h?.tunnelEntryIp || "").trim() || s === String(h?.ipv6 || "").trim()) ? s : getHostEntryAddresses(h)[0]?.value || s; };
  const targetStr = String(rule?.targetIp || "").trim() || "-", tf = addressFamily(rule?.targetIp);
  if (g && isChainGroup(g)) {
    const ms = enabledHostMembers(g); if (!ms.length) return null;
    const first = ms[0], fh = getH(first.hostId), fc = connOf(first, fh), eg = Number(g?.entryGroupId || 0) > 0 ? fgById.get(Number(g.entryGroupId)) : null;
    const ems = eg && normFgMode(eg) === "entry" ? enabledHostMembers(eg) : [];
    let inFam = ems.length ? litFamSet(fc) : hostEntryFams(fh);
    if (ems.length) {
      const fn = hName(fh, t("主机{0}", [Number(first.hostId || 0) || ""]));
      for (const em of ems) { const w = kernelFamWarn(tool, hEntry(getH(em.hostId), "入口主机{0}", em.hostId), hostEntryFams(getH(em.hostId)), t("{0} 连接地址", [fn]), addressFamily(fc)); if (w) return w; }
      if (!inFam.size) inFam = hostEntryFams(fh);
    }
    for (let i = 0; i < ms.length - 1; i++) {
      const nh = getH(ms[i + 1].hostId), nc = connOf(ms[i + 1], nh);
      const w = kernelFamWarn(tool, hEntry(getH(ms[i].hostId), "主机{0}", ms[i].hostId), inFam, t("{0} 连接地址", [hName(nh, t("主机{0}", [Number(ms[i + 1].hostId || 0) || ""]))]), addressFamily(nc));
      if (w) return w;
      inFam = litFamSet(nc); if (!inFam.size) inFam = hostEntryFams(nh);
    }
    return kernelFamWarn(tool, hEntry(getH(ms.at(-1).hostId), "主机{0}", ms.at(-1).hostId), inFam, t("最终目标 {0}", [targetStr]), tf);
  }
  if (g && normFgMode(g) === "failover" && g.groupType === "host") {
    for (const m of enabledHostMembers(g)) { const w = kernelFamWarn(tool, hEntry(getH(m.hostId), "成员主机{0}", m.hostId), hostEntryFams(getH(m.hostId)), t("最终目标 {0}", [targetStr]), tf); if (w) return w; }
    return null;
  }
  const eh = host || getH(rule?.hostId);
  return eh ? kernelFamWarn(tool, t("{0} 入口", [hName(eh, t("入口主机"))]), hostEntryFams(eh), t("目标 {0}", [targetStr]), tf) : null;
}
const ruleRouteHostIds = (r: any, tById: Map<number, any>, fgById: Map<number, any>) => {
  const g = r.forwardGroupId ? fgById.get(Number(r.forwardGroupId)) : null;
  if (isTunRule(r)) return getTunnelHopIds(tById.get(Number(r.tunnelId)));
  if (g && g.groupType !== "tunnel") { const m = forwardGroupRouteMembers(g).find((i: any) => i.memberType !== "tunnel" && Number(i.hostId || 0) > 0); if (m) return [Number(m.hostId)]; }
  return [Number(r.hostId || 0)].filter((id) => id > 0);
};
const sumTraffic = (rows: any[]) => rows.reduce((a, r: any) => ({ bytesIn: a.bytesIn + (Number(r.bytesIn) || 0), bytesOut: a.bytesOut + (Number(r.bytesOut) || 0), connections: a.connections + (Number(r.connections) || 0) }), { bytesIn: 0, bytesOut: 0, connections: 0 });
const toolIcon = (ft: unknown) => (ft === "iptables" || ft === "nftables" ? ShieldIcon : ft === "socat" ? ArrowsLeftRightIcon : ft === "gost" ? GraphIcon : LightningIcon);
const groupIcon = (type: RuleGroupType, cls = "h-4 w-4") => { const Icon = type === "chain" ? GitBranchIcon : type === "group" ? StackIcon : type === "tunnel" ? GraphIcon : ArrowsLeftRightIcon; return <Icon className={`${cls} text-foreground`} />; };

function RuleUsageSummary({ rule, totals, compact = false, iconOnly = false, embedded = false }: { rule: any; totals?: { bytesIn: number; bytesOut: number }; compact?: boolean; iconOnly?: boolean; embedded?: boolean }) {
  if (!isAdminManagedRule(rule)) return null;
  const init = rule.quotaUsedIn != null && rule.quotaUsedOut != null, known = init || !!totals;
  const used = ruleTrafficUsed(rule.trafficMode, init ? rule.quotaUsedIn : totals?.bytesIn || 0, init ? rule.quotaUsedOut : totals?.bytesOut || 0);
  const limit = Math.max(0, Number(rule.trafficLimit) || 0), mode = rule.trafficMode === "outbound" ? t("仅出向") : rule.trafficMode === "max" ? t("取最大值") : t("双向");
  const reason = rule.ruleLimitReason ? t(rule.ruleLimitReason === "expired" ? "规则已到期" : "规则流量额度已用尽") : "";
  const usage = t("已用 {0} / 额度 {1}", [known ? formatIecBytes(used) : "—", limit ? formatIecBytes(limit) : t("不限")]);
  if (iconOnly) return <Popover><WithTip tip={t("规则额度")}><PopoverTrigger asChild><button type="button" data-icon-button="true" aria-label={t("规则额度")} className={`pearl-button inline-flex h-8 w-8 -my-2 -mx-1 shrink-0 items-center justify-center rounded-[4px] hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30 ${rule.ruleLimitReason ? "text-destructive" : "text-muted-foreground hover:text-foreground"}`}><InfoIcon className="h-3.5 w-3.5" aria-hidden="true" /></button></PopoverTrigger></WithTip><PopoverContent aria-label={t("规则额度")} sideOffset={8} collisionPadding={12} className="action-menu-content w-64 max-w-[calc(100vw-1.5rem)] max-h-[var(--available-height)] overflow-y-auto p-0"><RuleUsageSummary rule={rule} totals={totals} embedded /></PopoverContent></Popover>;
  if (compact) return <WithTip tip={<RuleUsageSummary rule={rule} totals={totals} embedded />} contentClassName="w-64 p-0"><span tabIndex={0} className={`block truncate text-[11px] tabular-nums leading-4 ${rule.ruleLimitReason ? "text-destructive" : "text-muted-foreground"}`}>{reason || usage}</span></WithTip>;
  return <div className={embedded ? "min-w-0 space-y-2 p-3 text-[11px] leading-4" : "min-w-0 space-y-2 rounded-[8px] border border-border bg-secondary/45 bg-clip-padding p-3 text-[11px] leading-4"}><div className="flex flex-wrap justify-between gap-x-2 gap-y-1"><span className="text-muted-foreground">{t("管理员自定义规则")}</span><span className="[text-box:trim-both_cap_alphabetic]">{mode}</span></div><div className="break-words tabular-nums">{usage}</div>{limit > 0 && known && <><Progress value={Math.round(Math.min(100, (used / limit) * 100))} aria-label={t("流量用量")} className="h-1" indicatorClassName={used >= limit ? "bg-kumo-danger" : undefined} /><div className="tabular-nums text-muted-foreground">{t("剩余 {0}", [formatIecBytes(Math.max(0, limit - used))])}</div></>}{reason && <div className="text-pretty text-destructive">{reason}</div>}</div>;
}

export default function RulesPage() {
  const language = useLanguage(), desktopRuleTypeLabels = getDesktopRuleTypeLabels(), confirmDialog = useConfirmDialog(), { user } = useAuth();
  const isAdmin = user?.role === "admin", tableLayout = useRuleTableLayout(user), ruleTableRef = useRef<HTMLTableElement | null>(null);
  const [, setLocation] = useLocation(), search = useSearch(), isMobile = useIsMobile(), utils = trpc.useUtils();
  const { copiedKey, copy: copyWithFeedback } = useCopyState(), [probeRev, setProbeRev] = useState(0), invProbeIdsRef = useRef(new Set<number>());
  useEffect(() => { invProbeIdsRef.current.clear(); }, [user?.id]);
  const failoverOpts = useMemo<Array<{ value: FailoverStrategy; label: string }>>(() => [{ value: "fallback", label: t("主备模式 - 自上而下") }, { value: "round_robin", label: t("轮询模式 - 依次轮换") }, { value: "latency", label: t("智能分载 - 延迟自适应") }, { value: "random", label: t("随机模式 - 随机选择") }, { value: "ip_hash", label: t("哈希模式 - IP哈希") }], [language]);
  const failoverLabels: Record<FailoverStrategy, string> = { fallback: t("主备"), round_robin: t("轮询"), latency: t("智能分载"), random: t("随机"), ip_hash: t("IP哈希") };
  const unsupportedTitle = t("当前转发方式已停用，请编辑并切换到可用资源"), revokedTitle = t("资源授权已失效，请编辑规则并选择当前有权限的端口转发或隧道");
  const scopeLabels: Record<RuleTransferScopeType, string> = { local: t("端口转发"), tunnel: t("隧道转发"), chain: t("端口转发"), group: t("端口转发") };
  const scopeOpts: Array<{ value: RuleTransferScopeType; label: string }> = [{ value: "tunnel", label: t("隧道转发") }, { value: "local", label: t("端口转发") }];
  const invalidateRuleProbes = useCallback((ruleIds: Iterable<number> | undefined) => {
    if (!ruleIds) return;
    const ids = Array.from(new Set(Array.from(ruleIds).map(Number).filter((id) => Number.isInteger(id) && id > 0)));
    if (!ids.length) return;
    const set = invProbeIdsRef.current;
    for (const id of ids) { set.delete(id); set.add(id); while (set.size > 500) { const old = set.values().next().value; if (old === undefined) break; set.delete(old); } }
    clearRuleProbeCache(user?.id, ids); clearRuleStatusSnapshots(user?.id, ids); setProbeRev((r) => r + 1);
  }, [user?.id]);
  const normalPollOpts = { refetchInterval: adaptivePollingInterval(pollingInterval("normal")), refetchIntervalInBackground: false, staleTime: 10_000, refetchOnWindowFocus: false } as const;
  const { data: hosts, isFetched: hostsFetched } = trpc.hosts.options.useQuery(undefined, { staleTime: 60000, refetchOnWindowFocus: false });
  const { data: tunnels } = trpc.tunnels.options.useQuery(undefined, normalPollOpts);
  const { data: forwardGroups, isFetched: fgFetched, isError: fgError } = trpc.forwardGroups.options.useQuery(undefined, normalPollOpts);
  const { data: systemSettings, isFetched: sysFetched } = trpc.system.getSettings.useQuery(undefined, { staleTime: 60000, refetchOnWindowFocus: false });
  const [showDialog, setShowDialog] = useState(false), [editingId, setEditingId] = useState<number | null>(null), [editOrigProto, setEditOrigProto] = useState<RuleProtocol | null>(null);
  const [legacyEditId, setLegacyEditId] = useState<number | null>(null), [editFgRuleId, setEditFgRuleId] = useState<number | null>(null);
  const [resettingKey, setResettingKey] = useState<"all" | number | null>(null), [showCopyDialog, setShowCopyDialog] = useState(false), [form, setForm] = useState<RuleFormData>(defaultForm);
  useEffect(() => { if (showDialog && !editingId) setForm((p) => ({ ...p, limits: newRuleLimitsForm() })); }, [showDialog, editingId]);
  const filterResKey = ruleFilterStorageKey(RULE_FILTER_RESOURCE_STORAGE_KEY, user), catStorageKey = ruleFilterStorageKey(RULE_CATEGORY_STORAGE_KEY, user);
  const [filterResource, setFilterResource] = useState<RuleResourceFilter>(() => normalizeRuleResourceFilter(getStoredString(filterResKey, "all")));
  const [resMenuOpen, setResMenuOpen] = useState(false), [mobileFiltersOpen, setMobileFiltersOpen] = useState(false);
  const [resMenuType, setResMenuType] = useState<RuleTransferScopeType>(parseRuleResourceFilter(getStoredString(filterResKey, "all")).type || "local");
  const [filterUser, setFilterUser] = useState("self"), prevFilterId = useRef(filterResKey);
  useEffect(() => { if (prevFilterId.current === filterResKey) return; prevFilterId.current = filterResKey; const next = normalizeRuleResourceFilter(getStoredString(filterResKey, "all")); setFilterResource(next); setResMenuType(parseRuleResourceFilter(next).type || "local"); setFilterUser("self"); }, [filterResKey]);
  const [ruleSearch, setRuleSearch] = useState(""), [ruleCategory, setRuleCategory] = useUrlTab<RuleCategory>({ values: RULE_CATEGORIES, defaultValue: "all", storageKey: catStorageKey });
  const [viewMode, setViewMode] = useState<RuleViewMode>(() => getStoredRuleViewMode()), effectiveViewMode: RuleViewMode = isMobile ? "card" : viewMode;
  const [rulePageSize, setRulePageSize] = useState<RulePageSize>(() => getStoredRulePageSize(12)), [collapsed, setCollapsed] = useState<RuleGroupCollapsedState>(() => getStoredRuleGroupCollapsed());
  const effectiveRulesQuery = useMemo(() => (!isAdmin ? undefined : filterUser === "all" ? { scope: "all" as const } : { userId: Number(filterUser === "self" ? user!.id : filterUser) }), [filterUser, isAdmin, user?.id]);
  const createOwnerUserId = isAdmin && filterUser !== "self" && filterUser !== "all" ? Number(filterUser) : undefined;
  const [copyMode, setCopyMode] = useState<BatchMode>("copy"), [portStatus, setPortStatus] = useState<"idle" | "checking" | "available" | "used">("idle");
  const [portRangeErr, setPortRangeErr] = useState<string | null>(null), [portCfgErr, setPortCfgErr] = useState<string | null>(null);
  const portCheckRef = useRef(0), randPortRef = useRef(0), selAllRef = useRef(0), prevPageIdsRef = useRef<{ key: string; page: number; ids: Set<number> } | null>(null);
  const [copyRuleIds, setCopyRuleIds] = useState<number[]>([]), [selectedRuleIds, setSelectedRuleIds] = useState<number[]>([]), [fetchedAdminIds, setFetchedAdminIds] = useState<Set<number>>(() => new Set());
  const [inlineBusy, setInlineBusy] = useState(false), [selectingAll, setSelectingAll] = useState(false);
  const [copySearch, setCopySearch] = useState(""), [copyCat, setCopyCat] = useState<RuleCategory>("all"), [copyHostId, setCopyHostId] = useState("all");
  useEffect(() => { setCopyHostId("all"); setCopyRuleIds([]); selAllRef.current += 1; setSelectingAll(false); setSelectedRuleIds([]); setFetchedAdminIds(new Set()); }, [filterUser, user?.id]);
  const [batchStep, setBatchStep] = useState(1), copyBodyRef = useRef<HTMLDivElement>(null);
  useEffect(() => { copyBodyRef.current?.scrollTo({ top: 0 }); }, [batchStep, copyMode]);
  const [copyTargetScope, setCopyTargetScope] = useState<RuleTransferScopeType>("local"), [copyTargetIds, setCopyTargetIds] = useState<number[]>([]);
  const copyTargetSelRef = useRef<{ scopeType: RuleTransferScopeType; resourceIds: number[] }>({ scopeType: "local", resourceIds: [] });
  const commitCopyTargets = useCallback((scopeType: RuleTransferScopeType, resourceIds: readonly number[]) => {
    const ids = Array.from(new Set(resourceIds.map(Number).filter((id) => Number.isInteger(id) && id > 0)));
    copyTargetSelRef.current = { scopeType, resourceIds: ids }; setCopyTargetScope(scopeType); setCopyTargetIds(ids);
  }, []);
  const [copyTargetSearch, setCopyTargetSearch] = useState(""), [copyConflict, setCopyConflict] = useState<"skip" | "auto" | "error">("auto"), [copyWorking, setCopyWorking] = useState(false);
  const [batchEdit, setBatchEdit] = useState<BatchEditFormData>({ routeMode: "local", forwardType: defaultForm.forwardType, tunnelId: null, forwardGroupId: null, targetIp: "", targetPort: 0 });
  const [showExport, setShowExport] = useState(false), [exportScope, setExportScope] = useState<RuleTransferScopeType>("tunnel"), [exportResId, setExportResId] = useState(""), exportPickedRef = useRef(false);
  const [showImport, setShowImport] = useState(false), [importScope, setImportScope] = useState<RuleTransferScopeType>("tunnel"), [importResId, setImportResId] = useState("");
  const [importText, setImportText] = useState(""), [importResults, setImportResults] = useState<FluxImportLineResult[]>([]), [importFileKey, setImportFileKey] = useState(0);
  const importFileRef = useRef<HTMLInputElement>(null), [importing, setImporting] = useState(false), importingRef = useRef(false);
  const pageReq = usePersistentPageRequest("justforward.rules.page"), pageRes = parseRuleResourceFilter(filterResource);
  const filterKey = [filterUser, filterResource, ruleCategory, ruleSearch.trim(), rulePageSize].join(":"), prevFilterKey = useRef(filterKey);
  useEffect(() => { if (prevFilterKey.current !== filterKey) { prevFilterKey.current = filterKey; pageReq.setPage(1); } }, [filterKey, pageReq.setPage]);
  useEffect(() => { selAllRef.current += 1; setSelectingAll(false); return () => { selAllRef.current += 1; }; }, [filterKey]);
  const rulePageQuery = trpc.rules.listPage.useQuery({ ...(effectiveRulesQuery || {}), page: pageReq.page, pageSize: rulePageSize, resourceType: pageRes.type, resourceId: pageRes.id, category: ruleCategory, search: ruleSearch }, { ...normalPollOpts, placeholderData: (p) => p });
  const needsFullList = showCopyDialog || showExport;
  const fullRulesQuery = trpc.rules.list.useQuery(effectiveRulesQuery as any, { enabled: needsFullList, ...normalPollOpts, placeholderData: (p: any) => p });
  useEffect(() => { if (needsFullList) void fullRulesQuery.refetch(); }, [needsFullList]);
  const { data: ruleSummary, isLoading: sumLoading, isPlaceholderData: sumPlaceholder } = trpc.rules.listSummary.useQuery({ ...(effectiveRulesQuery || {}), resourceType: pageRes.type, resourceId: pageRes.id, category: ruleCategory, search: ruleSearch }, { ...normalPollOpts, placeholderData: (p) => p });
  const rules = rulePageQuery.data?.items as any[] | undefined, isLoading = rulePageQuery.isLoading, dataReady = rulePageQuery.data !== undefined && !rulePageQuery.isPlaceholderData;
  const pageMeta = rulePageQuery.data ?? { activeItems: 0, totalItems: 0, scopeTotalItems: 0 }, ruleScopeTotal = Math.max(0, Number(pageMeta.scopeTotalItems) || 0);
  const ownerIds = useMemo(() => ruleOwnerOptionIds(rules || [], createOwnerUserId), [rules, createOwnerUserId]);
  const { data: users } = trpc.users.optionsByIds.useQuery({ ids: ownerIds }, { enabled: isAdmin && ownerIds.length > 0, staleTime: 60_000, refetchOnWindowFocus: false });
  const canAdd = isAdmin || user?.canAddRules === true;
  const hostById = useMemo(() => buildIdMap(hosts), [hosts]), tunnelById = useMemo(() => buildIdMap(tunnels), [tunnels]), userById = useMemo(() => buildIdMap(users), [users]), ruleById = useMemo(() => buildIdMap(rules), [rules]);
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
  const resetForm = () => { setForm({ ...defaultForm }); setEditingId(null); setEditOrigProto(null); setLegacyEditId(null); setEditFgRuleId(null); setPortStatus("idle"); };
  const createMut = trpc.rules.create.useMutation({ onSuccess: (d) => { void invalidateRuleQueries(); setShowDialog(false); resetForm(); toast.success(d.sourcePort ? t("规则创建成功，源端口: {0}", [d.sourcePort]) : t("规则创建成功")); }, onError: (e) => toast.error(e.message || t("创建失败")) });
  const updateMut = trpc.rules.update.useMutation({ onSuccess: (_d, v) => { invalidateRuleProbes([Number(v.id)]); void invalidateRuleQueries(); setShowDialog(false); resetForm(); toast.success(t("规则更新成功")); }, onError: (e) => toast.error(e.message || t("更新失败")) });
  const deleteMut = trpc.rules.delete.useMutation({ onSuccess: (_d, v) => { const id = Number(v.id); setSelectedRuleIds((p) => updateSelIds(p, { type: "deselect", ids: [id] })); invalidateRuleProbes([id]); void invalidateRuleQueries(); toast.success(t("规则已删除")); }, onError: (e) => toast.error(e.message || t("删除失败")) });
  const reorderMut = trpc.rules.reorder.useMutation({ onError: (e) => toast.error(e.message || t("排序保存失败")) });
  const toggleMut = trpc.rules.toggle.useMutation({ onSuccess: async (_d, v) => { invalidateRuleProbes([Number(v.id)]); await invalidateRuleQueries({ auth: true }); } });
  const [taskEnqueued, setTaskEnqueued] = useState(false), taskSubmitting = useRef(false);
  const runQueuedRules = async <T, R,>(items: readonly T[], title: string, action: (item: T) => RuleTaskAction, value: (r: RuleTaskResult, item: T) => R): Promise<Array<BatchOpResult<T, R>>> => {
    if (taskSubmitting.current) throw Error(t("已有批量任务正在提交或执行"));
    if (!user) throw Error(t("请先登录"));
    taskSubmitting.current = true;
    try {
      const task = await submitRuleTask({ enqueue: (i) => utils.client.rules.enqueueTask.mutate(i), lookup: (i) => utils.client.rules.taskLookup.query(i) }, user.id, title, items.map(action), () => setTaskEnqueued(true));
      return (task.results || []).map((r) => (r.status === "failed" || r.status === "cancelled" ? { item: items[r.index], status: "rejected" as const, reason: Error(r.error || t("任务已停止，该项未执行")) } : { item: items[r.index], status: "fulfilled" as const, value: value(r, items[r.index]) }));
    } finally { taskSubmitting.current = false; setTaskEnqueued(false); }
  };
  const [trafficDetailRule, setTrafficDetailRule] = useState<{ id: number; name: string; isForwardChain?: boolean } | null>(null);
  const [selfTestRule, setSelfTestRule] = useState<{ id: number; name: string } | null>(null);
  const protoSettings = useMemo(() => normalizeForwardProtocolSettings(systemSettings?.forwardProtocols), [systemSettings?.forwardProtocols]);
  const protoUnsupported = (k: ForwardProtocolKey | null | undefined) => (k && FORWARD_PROTOCOL_LABELS[k]) || t("该协议");
  const ftLabel = (ft: unknown) => FORWARD_TYPE_LABELS[String(ft || "") as ForwardType] || String(ft || "") || "-";
  const isProtoEnabled = useCallback((k: ForwardProtocolKey | null | undefined) => !!k && protoSettings[k] !== false, [protoSettings]);
  const getTunProtoKey = useCallback((tun: any): ForwardProtocolKey | null => { const m = String(tun?.mode || "").toLowerCase(); return (TUNNEL_PROTOCOLS as readonly string[]).includes(m) ? (m as ForwardProtocolKey) : null; }, []);
  const getRuleProtoKey = useCallback((r: any): ForwardProtocolKey | null => (isTunRule(r) ? getTunProtoKey(tunnelById.get(Number(r.tunnelId))) : (r.forwardType as ForwardProtocolKey)), [getTunProtoKey, tunnelById]);
  const isRuleSupported = useCallback((r: any) => isTunnelRuleProtocolSupported(r, tunnelById, getTunProtoKey, isProtoEnabled), [getTunProtoKey, isProtoEnabled, tunnelById]);
  const supportedTunnels = useMemo(() => (tunnels || []).filter((tun: any) => Boolean(tun?.isEnabled) && isProtoEnabled(getTunProtoKey(tun))), [getTunProtoKey, isProtoEnabled, tunnels]);
  const availableTunnels = useMemo(() => (form.routeMode === "tunnel" ? supportedTunnels : form.hostId ? supportedTunnels.filter((tun: any) => tun.entryHostId === form.hostId) : []), [form.hostId, form.routeMode, supportedTunnels]);
  const isLegacyEdit = editingId !== null && legacyEditId === editingId;
  const isFgMode = isGroupBackedMode(form.routeMode, form.forwardGroupId) || ((isLegacyEdit || (editingId !== null && editFgRuleId === editingId)) && form.routeMode === "local");
  const selectedHost = isFgMode || !form.hostId ? null : hostById.get(Number(form.hostId)) || null;
  const selectedTunnel = form.tunnelId ? tunnelById.get(Number(form.tunnelId)) || null : null;
  const selectedFg = form.forwardGroupId ? forwardGroupById.get(Number(form.forwardGroupId)) || null : null;
  const tunEntryHostId = form.routeMode === "tunnel" ? Number(form.hostId || selectedTunnel?.entryHostId || 0) : Number(form.hostId || 0);
  const hasPortRes = isFgMode ? !!form.forwardGroupId : tunEntryHostId > 0;
  const { data: effPortPolicy, isLoading: portPolLoading, isError: portPolError } = trpc.rules.effectivePortPolicy.useQuery({ ...(isFgMode && form.forwardGroupId ? { forwardGroupId: Number(form.forwardGroupId) } : { hostId: tunEntryHostId, tunnelId: form.routeMode === "tunnel" ? form.tunnelId : null }), userId: editingId ? undefined : createOwnerUserId }, { enabled: showDialog && hasPortRes, staleTime: 30000, refetchOnWindowFocus: false });
  const sourcePortRangeText = hasPortRes ? localizePortPolicyRangeText(effPortPolicy?.rangeText) || (portPolLoading ? t("读取中...") : portPolError ? t("暂不可用") : t("读取中...")) : t("请选择链路");
  const portStatusHint = portStatus === "used" ? { text: portRangeErr && /必须在.*(?:范围|区间)|must be.*range/i.test(portRangeErr) ? t("超范围") : t("不可用"), title: (portRangeErr && translateErrorNotificationText(portRangeErr)) || t("端口已被占用") } : portStatus === "available" ? { text: t("可用"), title: t("允许端口范围: {0}", [sourcePortRangeText]) } : null;
  const opOwner = createOwnerUserId ? userById.get(createOwnerUserId) : user;
  const opOwnerLabel = opOwner?.name || opOwner?.username || t("用户 #{0}", [createOwnerUserId || user?.id]);
  const { tunnelAvailabilityById, groupAvailabilityById } = useMemo(() => buildLinkAvailabilityIndex({ hosts, tunnels, groups: forwardGroups, isTunnelSupported: (tun: any) => isProtoEnabled(getTunProtoKey(tun)) }), [forwardGroups, getTunProtoKey, hosts, isProtoEnabled, language, tunnels]);
  const getRuleEntryHostId = useCallback((rule: any) => {
    const g = rule.forwardGroupId ? forwardGroupById.get(Number(rule.forwardGroupId)) : null;
    if (g) {
      const m = [...(g.members || [])].filter((i: any) => i.isEnabled !== false).sort((a: any, b: any) => Number(a.priority) - Number(b.priority)).find((i: any) => Number(i.hostId || 0) > 0 || Number(i.tunnelId || 0) > 0);
      if (Number(m?.hostId || 0) > 0) return Number(m.hostId);
      const tun = Number(m?.tunnelId || 0) > 0 ? tunnelById.get(Number(m.tunnelId)) : null;
      if (Number(tun?.entryHostId || 0) > 0) return Number(tun.entryHostId);
    }
    const tun = rule.tunnelId ? tunnelById.get(Number(rule.tunnelId)) : null;
    return Number(tun?.entryHostId || 0) > 0 ? Number(tun.entryHostId) : Number(rule.hostId || 0);
  }, [forwardGroupById, tunnelById]);
  const allowedFts = useMemo<ForwardType[]>(() => resolveAllowedForwardTypes(user as any), [user]);
  const usableFts = useMemo(() => allowedFts.filter((ft) => isProtoEnabled(ft)), [allowedFts, isProtoEnabled]);
  const groupBuckets = useMemo(() => {
    const availPort: any[] = [], availChain: any[] = [], availFailover: any[] = [], port: any[] = [], chain: any[] = [], failover: any[] = [];
    for (const g of forwardGroups || []) {
      const m = normFgMode(g);
      if (m === "port") port.push(g); else if (m === "chain") chain.push(g); else if (m === "failover") failover.push(g);
      if ((m === "port" || m === "failover" || m === "chain") && g.isEnabled && (g.members || []).length > 0) {
        if (m === "port" && usableFts.includes(fgForwardType(g))) availPort.push(g);
        else if (m === "chain") availChain.push(g); else if (m === "failover") availFailover.push(g);
      }
    }
    return { availPort, availChain, availFailover, port, chain, failover };
  }, [forwardGroups, usableFts]);
  const availGroupsFor = useCallback((m: RuleRouteMode) => (m === "local" ? groupBuckets.availPort : m === "chain" ? groupBuckets.availChain : m === "group" ? groupBuckets.availFailover : []), [groupBuckets]);
  const getTransferRes = useCallback((tp: RuleTransferScopeType): any[] => (tp === "local" ? groupBuckets.port : tp === "tunnel" ? (tunnels || []) : tp === "chain" ? groupBuckets.chain : groupBuckets.failover), [groupBuckets, tunnels]);
  const getImportRes = useCallback((tp: RuleTransferScopeType): any[] => (tp === "local" ? groupBuckets.availPort : tp === "tunnel" ? (allowedFts.includes("gost") ? supportedTunnels : []) : tp === "chain" ? groupBuckets.availChain : groupBuckets.availFailover), [allowedFts, groupBuckets, supportedTunnels]);
  useEffect(() => {
    const sel = parseRuleResourceFilter(filterResource);
    if (!sel.type || !sel.id || (sel.type === "tunnel" ? !Array.isArray(tunnels) : !Array.isArray(forwardGroups)) || getTransferRes(sel.type).some((r: any) => Number(r.id) === sel.id)) return;
    setFilterResource("all"); storeString(filterResKey, "all");
  }, [filterResource, filterResKey, getTransferRes, forwardGroups, tunnels]);
  const exportRes = useMemo(() => getTransferRes(exportScope), [exportScope, getTransferRes]), importRes = useMemo(() => getImportRes(importScope), [getImportRes, importScope]);
  const exportResById = useMemo(() => buildIdMap(exportRes), [exportRes]), importResById = useMemo(() => buildIdMap(importRes), [importRes]);
  useEffect(() => {
    const sync = (list: any[], byId: Map<number, any>, cur: string, set: (v: string) => void) => { const fid = list[0]?.id; if (!fid) { if (cur) set(""); } else if (!cur || !byId.has(Number(cur))) set(String(fid)); };
    sync(exportRes, exportResById, exportResId, setExportResId); sync(importRes, importResById, importResId, setImportResId);
  }, [exportResById, exportResId, exportRes, importResById, importResId, importRes]);
  const effRouteFt: ForwardType = form.routeMode === "tunnel" ? "gost" : isFgMode ? fgForwardType(selectedFg, form.forwardType) : form.forwardType;
  const canUseLocal = groupBuckets.availPort.length > 0, canUseGost = allowedFts.includes("gost") && supportedTunnels.length > 0, canCreateRule = canUseLocal || canUseGost;
  const routeTabItems: SlidingTabItem<RuleRouteMode>[] = [{ value: "tunnel", label: t("隧道转发"), icon: GraphIcon, disabled: !canUseGost }, { value: "local", label: t("端口转发"), icon: ArrowsLeftRightIcon, disabled: !canUseLocal }];
  const setRouteMode = (mode: RuleRouteMode) => {
    if (mode === form.routeMode || (mode === "local" && !canUseLocal) || (mode === "tunnel" && !canUseGost)) return;
    const usesFg = mode === "chain" || mode === "group" || (mode === "local" && canUseLocal), nextGroups = availGroupsFor(mode);
    const reuseTun = selectedTunnel && supportedTunnels.some((x: any) => Number(x.id) === Number(selectedTunnel.id)) ? selectedTunnel : null;
    const nextTun = mode === "tunnel" ? (reuseTun || availableTunnels[0] || supportedTunnels[0]) : null;
    if ((mode === "tunnel" && !nextTun) || (usesFg && !nextGroups.length) || (mode === "local" && !usesFg)) return;
    const exp = mode === "local" ? "port" : mode === "chain" ? "chain" : "failover";
    const reuseFg = selectedFg && normFgMode(selectedFg) === exp && nextGroups.some((g: any) => Number(g.id) === Number(selectedFg.id)) ? selectedFg : null;
    const nextFg = usesFg ? (reuseFg || nextGroups[0]) : null;
    const nextFt = mode === "tunnel" ? "gost" : fgForwardType(nextFg, usableFts.includes(form.forwardType) ? form.forwardType : usableFts[0]);
    if (!nextFt) return;
    portCheckRef.current += 1; setPortStatus("idle"); setPortRangeErr(null);
    setForm((p) => ({ ...p, routeMode: mode, forwardType: nextFt, tunnelId: mode === "tunnel" && nextTun ? Number(nextTun.id) : null, forwardGroupId: usesFg && nextFg ? Number(nextFg.id) : null, hostId: mode === "tunnel" && nextTun ? nextTun.entryHostId : null, failoverEnabled: false }));
  };
  const openCreate = (preferred?: RuleRouteMode) => {
    resetForm();
    const pg = canUseLocal ? groupBuckets.availPort[0] : null, lft = pg ? fgForwardType(pg, defaultForm.forwardType) : null, ft = canUseGost ? supportedTunnels[0] : null, hasLocal = !!pg && !!lft;
    if (preferred === "local") { if (!hasLocal) return void toast.error(t("暂无可用端口转发，请检查链路配置或资源授权")); setForm({ ...defaultForm, routeMode: "local", hostId: null, forwardType: lft, tunnelId: null, forwardGroupId: Number(pg.id) }); setShowDialog(true); return; }
    if (!hasLocal && !ft) return void toast.error(t("暂无可用转发资源，请检查链路配置或资源授权。"));
    const rm: RuleRouteMode = hasLocal ? "local" : "tunnel";
    setForm({ ...defaultForm, routeMode: rm, hostId: rm === "tunnel" && ft ? ft.entryHostId : null, forwardType: rm === "tunnel" ? "gost" : lft!, tunnelId: rm === "tunnel" && ft ? ft.id : null, forwardGroupId: rm === "local" && pg ? Number(pg.id) : null });
    setShowDialog(true);
  };
  useEffect(() => {
    const params = new URLSearchParams(search); if (params.get("create") !== "local" || !hostsFetched || !fgFetched || !sysFetched) return;
    params.delete("create"); setLocation(`/rules${params.toString() ? `?${params.toString()}` : ""}`, { replace: true });
    if (!canAdd) return void toast.error(t("当前账号没有添加转发规则的权限"));
    openCreate("local");
  }, [search, setLocation, hostsFetched, fgFetched, sysFetched, canAdd, canUseLocal, groupBuckets.availPort, usableFts]);
  const isChainFg = form.routeMode === "chain" || isChainGroup(selectedFg), mbUsesTun = form.routeMode === "tunnel" || (!isChainFg && selectedFg?.groupType === "tunnel");
  const mbIsTun = (form.routeMode === "tunnel" && isGostMbTun(selectedTunnel)) || isFgMbTunSupported(selectedFg, tunnelById);
  const canAutoGost = !isChainFg && !mbUsesTun && effRouteFt !== "gost" && effRouteFt !== "realm" && effRouteFt !== "justforward" && usableFts.includes("gost") && form.routeMode === "local" && normFgMode(selectedFg) !== "port";
  const canUseMb = !isChainFg && ((mbUsesTun && (effRouteFt === "gost" || effRouteFt === "realm") && mbIsTun) || (!mbUsesTun && (effRouteFt === "gost" || effRouteFt === "realm" || effRouteFt === "justforward")) || canAutoGost);
  const mbEngines = useMemo<TunnelEngine[]>(() => {
    if (form.routeMode === "tunnel" && selectedTunnel) return [getTunnelEngineByMode(selectedTunnel.mode)];
    if (mbUsesTun && selectedFg) {
      const engs = (selectedFg.members || []).filter((m: any) => m?.isEnabled !== false && Number(m?.tunnelId || 0) > 0).map((m: any) => getTunnelEngineByMode(tunnelById.get(Number(m.tunnelId))?.mode));
      return engs.length ? Array.from(new Set(engs)) : ["gost"];
    }
    return [canAutoGost ? "gost" : (effRouteFt === "realm" || effRouteFt === "justforward" ? effRouteFt : "gost")];
  }, [canAutoGost, effRouteFt, form.routeMode, mbUsesTun, selectedFg, selectedTunnel, tunnelById]);
  const mbTunnelModes = useMemo<string[]>(() => {
    if (form.routeMode === "tunnel" && selectedTunnel) return [String(selectedTunnel.mode || "")];
    if (mbUsesTun && selectedFg) {
      return (selectedFg.members || []).filter((m: any) => m?.isEnabled !== false && Number(m?.tunnelId || 0) > 0).map((m: any) => String(tunnelById.get(Number(m.tunnelId))?.mode || "")).filter(Boolean);
    }
    return [];
  }, [form.routeMode, mbUsesTun, selectedFg, selectedTunnel, tunnelById]);
  const supportedFailoverOpts = useMemo(() => failoverOpts.filter((o) => mbEngines.every((eng) => isLoadBalanceStrategySupported(eng, o.value)) && !mbTunnelModes.some((mode) => isTunnelRuleMultiTargetIpHashUnsupported({ tunnelMode: mode, protocol: form.protocol, failoverEnabled: true, failoverStrategy: o.value }))), [failoverOpts, form.protocol, mbEngines, mbTunnelModes]);
  const tunnelUdpIpHashUnsupported = canUseMb && mbTunnelModes.some((mode) => isTunnelRuleMultiTargetIpHashUnsupported({ tunnelMode: mode, protocol: form.protocol, failoverEnabled: true, failoverStrategy: form.failoverStrategy }));
  const failoverStrategyUnsupported = canUseMb && !supportedFailoverOpts.some((o) => o.value === form.failoverStrategy);
  const currentUnsupportedFailoverOpt = useMemo(() => (failoverStrategyUnsupported ? failoverOpts.find((o) => o.value === form.failoverStrategy) ?? null : null), [failoverOpts, failoverStrategyUnsupported, form.failoverStrategy]);
  const mbDisabledText = isChainFg ? t("转发链不支持多远程地址负载。") : mbUsesTun && !mbIsTun ? t("当前隧道或转发工具不支持多远程地址负载。") : effRouteFt !== "gost" && effRouteFt !== "realm" && effRouteFt !== "justforward" && !canAutoGost ? t("iptables / nftables / socat 仅支持单个远程地址，多地址负载请使用隧道转发或 JustForward / GOST / Realm 端口转发。") : "";
  const parsedRemote = useMemo(() => parseRemoteAddressesInput(form.remoteAddressesText), [form.remoteAddressesText, language]), remoteCount = parsedRemote.targets.length;
  const kernelWarn = useMemo(() => buildKernelWarning(form, selectedHost, selectedFg, hostById, forwardGroupById), [form, selectedHost, selectedFg, hostById, forwardGroupById, language]);
  const checkPort = useCallback(async () => {
    const cid = ++portCheckRef.current, { routeMode, hostId, forwardGroupId, tunnelId, sourcePort, protocol } = form;
    if (!sourcePort || sourcePort < 1 || (isFgMode ? !forwardGroupId : !hostId)) return;
    if (!isValidPort(sourcePort)) { setPortRangeErr(t("端口必须在 1-65535 之间")); setPortStatus("used"); return; }
    setPortRangeErr(null); setPortCfgErr(null); setPortStatus("checking");
    try {
      const res = await utils.rules.checkPort.fetch({ userId: editingId ? undefined : createOwnerUserId, ...(isFgMode ? { forwardGroupId: Number(forwardGroupId) } : { hostId: Number(hostId), tunnelId: routeMode === "tunnel" ? tunnelId : null }), sourcePort, excludeRuleId: editingId || undefined, protocol }, { staleTime: 0 });
      if (portCheckRef.current !== cid) return;
      setPortRangeErr(res.used && res.reason ? translateErrorNotificationText(res.reason) : null);
      setPortCfgErr(res.configurationError ? translateErrorNotificationText(res.configurationError) : null);
      setPortStatus(res.used ? "used" : "available");
    } catch (e: any) { if (portCheckRef.current === cid) { setPortStatus("idle"); setPortCfgErr(e?.message ? translateErrorNotificationText(e.message) : t("端口检查失败，请重试")); } }
  }, [form.forwardGroupId, form.hostId, form.protocol, form.routeMode, form.sourcePort, form.tunnelId, editingId, createOwnerUserId, utils, isFgMode]);
  useEffect(() => () => { portCheckRef.current += 1; randPortRef.current += 1; selAllRef.current += 1; }, []);
  useEffect(() => { portCheckRef.current += 1; randPortRef.current += 1; setPortStatus("idle"); setPortRangeErr(null); setPortCfgErr(null); }, [showDialog, editingId, createOwnerUserId, form.forwardGroupId, form.hostId, form.protocol, form.routeMode, form.sourcePort, form.tunnelId, isFgMode]);
  useEffect(() => { if (!showDialog) return; if (form.sourcePort > 0 && (isFgMode ? !!form.forwardGroupId : !!form.hostId)) { const tm = setTimeout(checkPort, 500); return () => clearTimeout(tm); } setPortStatus("idle"); }, [showDialog, form.sourcePort, form.forwardGroupId, form.hostId, form.protocol, form.routeMode, form.tunnelId, checkPort, isFgMode]);
  useEffect(() => { if (form.routeMode === "local" && !editingId && usableFts.length > 0 && !usableFts.includes(form.forwardType)) setForm((p) => ({ ...p, forwardType: usableFts[0], tunnelId: null })); }, [editingId, form.forwardType, form.routeMode, usableFts]);
  useEffect(() => {
    if (!isFgMode) return;
    const cands = availGroupsFor(form.routeMode);
    if (!selectedFg && cands.length > 0) { if (!(isLegacyEdit && form.routeMode === "local" && !form.forwardGroupId)) setForm((p) => ({ ...p, forwardGroupId: Number(cands[0].id) })); return; }
    if (!selectedFg && !cands.length && form.forwardGroupId && fgFetched) return void setForm((p) => ({ ...p, forwardGroupId: null }));
    const exp = form.routeMode === "local" ? "port" : form.routeMode === "chain" ? "chain" : "failover";
    if (selectedFg && normFgMode(selectedFg) !== exp) return void setForm((p) => ({ ...p, forwardGroupId: cands[0] ? Number(cands[0].id) : null, failoverEnabled: form.routeMode === "chain" ? false : p.failoverEnabled }));
    const gft = fgForwardType(selectedFg, form.forwardType);
    if (selectedFg && form.forwardType !== gft) setForm((p) => ({ ...p, forwardType: gft }));
  }, [availGroupsFor, form.forwardGroupId, form.forwardType, form.routeMode, fgFetched, isFgMode, isLegacyEdit, selectedFg]);
  useEffect(() => { if (form.failoverEnabled && !canUseMb) setForm((p) => ({ ...p, failoverEnabled: false })); }, [canUseMb, form.failoverEnabled]);
  const handleRandomPort = async () => {
    if (isFgMode ? !form.forwardGroupId : !form.hostId) return void toast.error(isFgMode ? t(form.routeMode === "local" ? "请先选择端口转发" : form.routeMode === "chain" ? "请先选择转发链" : "请先选择转发组") : t("请先选择主机"));
    const rid = ++randPortRef.current;
    try {
      const res = await utils.rules.randomPort.fetch({ ...(isFgMode ? { forwardGroupId: Number(form.forwardGroupId) } : { hostId: Number(form.hostId), tunnelId: form.routeMode === "tunnel" ? form.tunnelId : null }), excludeRuleId: editingId || undefined, excludePort: form.sourcePort || undefined, protocol: form.protocol, userId: editingId ? undefined : createOwnerUserId }, { staleTime: 0 });
      if (randPortRef.current !== rid) return;
      portCheckRef.current += 1; setForm((p) => ({ ...p, sourcePort: res.port })); setPortRangeErr(null); setPortCfgErr(null); setPortStatus("available");
      toast.success(t("已分配随机端口: {0}", [res.port])); if (res.port === form.sourcePort) void checkPort();
    } catch (e: any) { if (randPortRef.current === rid) toast.error(e.message || t("无法获取随机端口")); }
  };
  const ruleFilters = useMemo<RuleFilterState>(() => ({ filterUser, filterResource, ruleCategory, searchQuery: ruleSearch, isAdmin, userId: user?.id, hostById, tunnelById, userById, forwardGroupById, getRuleEntryHostId, getHostEntryAddresses, getRuleCategory: getRuleCat, getRuleForwardGroupKind: ruleFgKind, getForwardGroupKindLabel: fgKindLabel, normalizeForwardGroupModeForRule: normFgMode, isForwardChainGroup: isChainGroup }), [filterResource, forwardGroupById, getRuleEntryHostId, hostById, isAdmin, ruleCategory, ruleSearch, filterUser, tunnelById, user?.id, userById]);
  const filteredRules = useMemo(() => rules || [], [rules]);
  const transferSourceRules = useMemo(() => (needsFullList ? ((fullRulesQuery.data as any[] | undefined) ?? filteredRules) : filteredRules).filter((r: any) => isAdmin || !isAdminManagedRule(r)), [filteredRules, fullRulesQuery.data, isAdmin, needsFullList]);
  const isBatchSelectable = useCallback((r: any) => !r.forwardGroupRuleId && !r.forwardGroupMemberId && isRuleSupported(r), [isRuleSupported]);
  const copyEntryHosts = useMemo(() => new Map(transferSourceRules.filter(isBatchSelectable).map((r: any) => [Number(r.id), getRuleBatchEntryHosts(r, { hostById, tunnelById, forwardGroupById })])), [transferSourceRules, isBatchSelectable, hostById, tunnelById, forwardGroupById, language]);
  const copyHostOpts = useMemo(() => ruleBatchHostOptions(copyEntryHosts), [copyEntryHosts]);
  const copyIdSet = useMemo(() => new Set(copyRuleIds.map(Number)), [copyRuleIds]), copyTargetIdSet = useMemo(() => new Set(copyTargetIds.map(Number)), [copyTargetIds]);
  const copyableRules = useMemo(() => { const bf: RuleFilterState = { ...ruleFilters, filterResource: "all", ruleCategory: copyCat, searchQuery: copySearch }; return transferSourceRules.filter((r: any) => isBatchSelectable(r) && matchesRuleBatchHost(copyEntryHosts.get(Number(r.id)) || [], copyHostId) && isForwardRuleVisibleByFilters(r, bf)); }, [copyCat, copySearch, isBatchSelectable, ruleFilters, transferSourceRules, copyEntryHosts, copyHostId]);
  const copySelectedRules = useMemo(() => transferSourceRules.filter((r: any) => copyIdSet.has(Number(r.id)) && !r.forwardGroupRuleId && !r.forwardGroupMemberId && (copyCat === "all" || getRuleCat(r, forwardGroupById) === copyCat) && matchesRuleBatchHost(copyEntryHosts.get(Number(r.id)) || [], copyHostId)), [copyCat, copyIdSet, transferSourceRules, copyEntryHosts, copyHostId, forwardGroupById]);
  const copyTargetResources = useMemo(() => getImportRes(copyTargetScope), [copyTargetScope, getImportRes]);
  const filteredCopyTargets = useMemo(() => {
    const kw = copyTargetSearch.trim().toLowerCase();
    return !kw ? copyTargetResources : copyTargetResources.filter((r: any) => [r?.id, r?.name, r?.description, r?.displayRemark, r?.domain, r?.forwardType, r?.groupMode, r?.groupType, r?.mode, r?.entryHostId, r?.exitHostId, fgKindLabel(r), copyTargetScope === "tunnel" ? getTunnelRouteText(r, hostById) : "", ...(r?.members || []).flatMap((m: any) => [m?.hostId, m?.tunnelId, m?.entryAddress, m?.connectHost, m?.name])].filter((v) => v != null && String(v).trim()).join(" ").toLowerCase().includes(kw));
  }, [copyTargetResources, copyTargetScope, copyTargetSearch, hostById, language]);
  const selCopyTargets = useMemo(() => copyTargetResources.filter((r: any) => copyTargetIdSet.has(Number(r.id))), [copyTargetIdSet, copyTargetResources]);
  const hasAnyRules = transferSourceRules.length > 0 || ruleScopeTotal > 0;
  const batchModeLabels: Record<BatchMode, string> = { operate: t("批量操作"), copy: t("批量复制"), edit: t("批量编辑") };
  const batchSteps = BATCH_STAGES[copyMode], batchIsFinal = batchStep === batchSteps.length;
  const batchStepLabels = { selectRules: t("选择规则"), configureTarget: t("选择目标"), editRules: t("编辑内容"), confirm: t("确认执行"), operate: t("批量操作") };
  const allCopyRulesSel = copyableRules.length > 0 && copyableRules.every((r: any) => copyIdSet.has(Number(r.id)));
  const allCopyTargetsSel = filteredCopyTargets.length > 0 && filteredCopyTargets.every((r: any) => copyTargetIdSet.has(Number(r.id)));
  const emptyBatchEdit = useCallback((): BatchEditFormData => ({ routeMode: canUseLocal ? "local" : canUseGost ? "tunnel" : "local", forwardType: defaultForm.forwardType, tunnelId: null, forwardGroupId: null, targetIp: "", targetPort: 0 }), [canUseGost, canUseLocal]);
  const selBatchTun = batchEdit.tunnelId ? tunnelById.get(Number(batchEdit.tunnelId)) || null : null;
  const selBatchFg = batchEdit.forwardGroupId ? forwardGroupById.get(Number(batchEdit.forwardGroupId)) || null : null;
  const batchEditGroups = availGroupsFor(batchEdit.routeMode), batchTargetIp = String(batchEdit.targetIp || "").trim(), batchTargetPort = Number(batchEdit.targetPort || 0);
  const hasBatchRoute = batchEdit.routeMode === "tunnel" ? !!selBatchTun : !!selBatchFg, hasBatchIp = batchTargetIp.length > 0, hasBatchPort = isValidPort(batchTargetPort);
  const hasBatchChanges = hasBatchRoute || hasBatchIp || hasBatchPort;
  const openCopyDialog = (preferred?: BatchMode | unknown) => {
    if (!hasAnyRules) return;
    const next = typeof preferred === "string" && BATCH_MODES.includes(preferred as BatchMode) ? (preferred as BatchMode) : "operate";
    setBatchStep(1); setCopyMode(next); setBatchEdit(emptyBatchEdit()); setCopyCat(ruleCategory); setCopyHostId("all"); setCopySearch(ruleSearch);
    commitCopyTargets(canUseLocal ? "local" : canUseGost ? "tunnel" : "group", []); setCopyTargetSearch(""); setCopyRuleIds([]); setCopyConflict("auto"); setShowCopyDialog(true);
  };
  const openExportDialog = () => {
    exportPickedRef.current = false;
    const scopes: RuleTransferScopeType[] = ruleCategory === "local" ? ["local", "tunnel"] : ["tunnel", "local"];
    let ns = scopes[0], nid = "";
    for (const s of scopes) { const m = getTransferRes(s).find((r: any) => getRulesForScope(s, String(r.id)).length > 0); if (m) { ns = s; nid = String(m.id); break; } }
    if (!nid) for (const s of scopes) { const f = getTransferRes(s)[0]; if (f) { ns = s; nid = String(f.id); break; } }
    setExportScope(ns); setExportResId(nid); setShowExport(true);
  };
  const openImportDialog = () => {
    if (!canAdd) return void toast.error(t("当前账号没有添加转发规则的权限"));
    if (!canCreateRule) return void toast.error(t("暂无可用转发资源"));
    const s: RuleTransferScopeType = ruleCategory === "local" && canUseLocal ? "local" : canUseGost ? "tunnel" : "local";
    setImportScope(s); setImportResId(getImportRes(s)[0] ? String(getImportRes(s)[0].id) : ""); setImportText(""); setImportResults([]); setImportFileKey((k) => k + 1); setShowImport(true);
  };
  const invalidBackupList = (rule: any) => rule.failoverEnabled && !parseRuleFailoverTargetsStrict(rule.failoverTargets).ok;
  const openEdit = (rule: any) => {
    if (invalidBackupList(rule)) return void toast.error(t("备用目标配置无效，已阻止覆盖或复制该规则"));
    const hasFg = Number(rule.forwardGroupId || 0) > 0, resolved = resolveEditRuleRouteState(rule, hasFg ? forwardGroupById.get(Number(rule.forwardGroupId)) : null, fgFetched);
    setForm({ hostId: hasFg && resolved.forwardGroupId === null ? null : rule.hostId, limits: newRuleLimitsForm(rule), name: rule.name, routeMode: resolved.routeMode, forwardType: rule.forwardType, justforwardTcpMode: normalizeJustForwardTcpMode(rule.justforwardTcpMode), protocol: rule.protocol, tunnelId: rule.tunnelId || null, forwardGroupId: resolved.forwardGroupId, sourcePort: rule.sourcePort, targetIp: rule.targetIp, targetPort: rule.targetPort, remoteAddressesText: formatRuleRemoteAddressesText(rule.targetIp, rule.targetPort, rule.failoverEnabled ? rule.failoverTargets : []), failoverEnabled: !!rule.failoverEnabled, failoverStrategy: normFailover(rule.failoverStrategy), failoverSeconds: Number(rule.failoverSeconds || 60), recoverSeconds: Number(rule.recoverSeconds || 120), autoFailback: rule.autoFailback !== false, udpExpectReply: !!rule.udpExpectReply });
    setEditingId(rule.id); setEditOrigProto(normalizeRuleProtocol(rule.protocol)); setLegacyEditId(!hasFg && !isTunRule(rule) ? Number(rule.id) : null); setEditFgRuleId(hasFg ? Number(rule.id) : null); setPortStatus("idle"); setShowDialog(true);
  };
  const handleDeleteOne = async (rule: any) => {
    if (deleteMut.isPending) return;
    if (await confirmDialog({ title: t("删除转发规则"), description: t("确认删除 \"{0}\"？", [rule?.name || ""]), confirmText: t("删除"), tone: "destructive" })) deleteMut.mutate({ id: rule.id });
  };
  const handleCopyRules = async () => {
    if (!canAdd) return void toast.error(t("当前账号没有添加转发规则的权限"));
    if (copySelectedRules.some(invalidBackupList)) return void toast.error(t("备用目标配置无效，已阻止覆盖或复制该规则"));
    if (!copySelectedRules.length) return void toast.error(t("请选择要复制的规则"));
    const sel = copyTargetSelRef.current, targetType = sel.scopeType, tidSet = new Set(sel.resourceIds.map(Number)), targets = getImportRes(targetType).filter((r: any) => tidSet.has(Number(r.id)));
    if (!targets.length) return void toast.error(t("请选择目标") + scopeLabels[targetType]);
    setCopyWorking(true);
    try {
      const defName = t("复制规则"), isTun = targetType === "tunnel";
      const res = await runQueuedRules(targets.flatMap((resource: any) => copySelectedRules.map((rule: any) => ({ resource, rule }))), "批量复制", ({ resource, rule }) => ({
        operation: "create", conflictStrategy: copyConflict,
        input: { ...BASE_GOST, hostId: isTun ? Number(resource.entryHostId) : undefined, userId: createOwnerUserId, name: String(rule.name || defName).trim().slice(0, 128) || defName, forwardType: isTun ? tunnelRuleForwardType(resource) : fgForwardType(resource, rule.forwardType), justforwardTcpMode: !isTun && fgForwardType(resource, rule.forwardType) === "justforward" ? normalizeJustForwardTcpMode(resource?.justforwardTcpMode ?? rule.justforwardTcpMode) : "sockmap", protocol: normalizeRuleProtocol(rule.protocol), tunnelId: isTun ? Number(resource.id) : null, forwardGroupId: !isTun ? Number(resource.id) : null, sourcePort: Number(rule.sourcePort || 0), targetIp: String(rule.targetIp || ""), targetPort: Number(rule.targetPort || 0), telegramErrorNotifyEnabled: false, proxyProtocolReceive: !!rule.proxyProtocolReceive, proxyProtocolSend: !!rule.proxyProtocolSend, proxyProtocolExitReceive: false, proxyProtocolExitSend: false, proxyProtocolVersion: Number(rule.proxyProtocolVersion) === 2 ? 2 : 1, tcpFastOpen: !!rule.tcpFastOpen, zeroCopy: !!rule.zeroCopy, udpOverTcp: !!rule.udpOverTcp, udpOverTcpPort: Number(rule.udpOverTcpPort || 0), failoverEnabled: !!rule.failoverEnabled, failoverStrategy: normFailover(rule.failoverStrategy), failoverTargets: rule.failoverEnabled ? parseRuleFailoverTargets(rule.failoverTargets) : [], failoverSeconds: normalizePositiveRuleNumber(rule.failoverSeconds, 60), recoverSeconds: normalizePositiveRuleNumber(rule.recoverSeconds, 120), autoFailback: rule.autoFailback !== false, udpExpectReply: !!rule.udpExpectReply },
      }), (r) => ({ copied: r.status === "succeeded", skipped: r.status === "skipped" }));
      await invalidateRuleQueries({ traffic: true, refetchFull: showCopyDialog });
      if (!res.some((r) => r.status === "rejected") && res.some((r) => r.status === "fulfilled" && r.value.copied)) setShowCopyDialog(false);
    } catch (e: any) { toast.error(t("批量复制处理失败：") + (e?.message || t("请检查目标配置"))); } finally { setCopyWorking(false); }
  };
  const handleBatchEdit = async () => {
    if (!copySelectedRules.length) return void toast.error(t("请选择要批量编辑的规则"));
    if (!hasBatchChanges) return void toast.error(t("请至少选择要替换的入口资源，或填写目标地址/端口"));
    if (!hasBatchIp && !hasBatchPort) {
      if (batchEdit.routeMode === "tunnel" && !selBatchTun) return void toast.error(t("请选择要替换到的隧道"));
      if (batchEdit.routeMode !== "tunnel" && !selBatchFg) return void toast.error(t(batchEdit.routeMode === "local" ? "请选择要替换到的端口转发" : batchEdit.routeMode === "chain" ? "请选择要替换到的转发链" : "请选择要替换到的转发组"));
    }
    if (hasBatchIp && !isValidTargetHost(batchTargetIp)) return void toast.error(t("请输入有效的目标地址"));
    if (batchEdit.targetPort && !hasBatchPort) return void toast.error(t("请输入有效的目标端口"));
    setCopyWorking(true);
    try {
      const res = await runQueuedRules(copySelectedRules, "批量编辑", (rule: any) => {
        const input: Record<string, any> = { id: Number(rule.id) };
        if (hasBatchRoute) {
          const sp = Number(rule.sourcePort || 0);
          if (batchEdit.routeMode === "tunnel" && selBatchTun) Object.assign(input, { forwardType: tunnelRuleForwardType(selBatchTun), tunnelId: Number(selBatchTun.id), forwardGroupId: null, hostId: Number(selBatchTun.entryHostId), sourcePort: sp });
          else if (selBatchFg) Object.assign(input, { forwardGroupId: Number(selBatchFg.id), forwardType: fgForwardType(selBatchFg, rule.forwardType), sourcePort: sp });
        }
        if (hasBatchIp) input.targetIp = batchTargetIp;
        if (hasBatchPort) input.targetPort = batchTargetPort;
        return { operation: "update", input, conflictStrategy: hasBatchRoute ? copyConflict : "error" };
      }, (r) => ({ updated: r.status === "succeeded", skipped: r.status === "skipped" }));
      const upd = res.filter((r) => r.status === "fulfilled" && r.value.updated);
      invalidateRuleProbes(upd.map((r) => Number(r.item.id)));
      await invalidateRuleQueries({ traffic: true, refetchFull: showCopyDialog });
      if (!res.some((r) => r.status === "rejected") && upd.length > 0) setShowCopyDialog(false);
    } catch (e: any) { toast.error(t("批量编辑处理失败：") + (e?.message || t("请检查目标配置"))); } finally { setCopyWorking(false); }
  };
  const runBatchStatus = async (ids: number[], op: "enable" | "pause" | "restart", setBusy: (b: boolean) => void, onDone: (failed: number[]) => void, refetchFull = false) => {
    setBusy(true);
    try {
      const title = op === "enable" ? "批量启用" : op === "pause" ? "批量暂停" : "批量重启";
      const res = await runQueuedRules(ids, title, (id) => ({ operation: op === "restart" ? "restart" : "toggle", input: op === "restart" ? { id } : { id, isEnabled: op === "enable" }, conflictStrategy: "error" }), (r) => r.value || {});
      onDone(res.filter((r) => r.status === "rejected").map((r) => Number(r.item)));
      invalidateRuleProbes(ids); void invalidateRuleQueries({ traffic: true, auth: true, refetchFull });
    } catch (e) { toast.error(batchErr(e)); } finally { setBusy(false); }
  };
  const runBatchDelete = async (rawIds: number[], setBusy: (b: boolean) => void, refetchFull = false) => {
    const ids = Array.from(new Set(rawIds));
    if (!ids.length || !(await confirmDialog({ title: t("删除转发规则"), description: t("确认删除选中的 {0} 条转发规则？", [ids.length]), confirmText: t("删除"), tone: "destructive" }))) return;
    setBusy(true);
    try {
      const res = await runQueuedRules(ids, "批量删除", (id) => ({ operation: "delete", input: { id }, conflictStrategy: "error" }), (_r, id) => id);
      const del = res.filter((r): r is Extract<typeof r, { status: "fulfilled" }> => r.status === "fulfilled").map((r) => Number(r.value));
      invalidateRuleProbes(del); setCopyRuleIds((p) => updateSelIds(p, { type: "deselect", ids: del })); setSelectedRuleIds((p) => updateSelIds(p, { type: "deselect", ids: del }));
      await invalidateRuleQueries({ traffic: true, refetchFull });
    } catch (e: any) { toast.error(t("批量删除失败：") + (e?.message || t("请稍后重试"))); } finally { setBusy(false); }
  };
  const handleSubmit = async () => {
    let limitPayload: Partial<ReturnType<typeof ruleLimitsPayload>> = {};
    if (isAdmin) { try { limitPayload = ruleLimitsPayload(form.limits); } catch (e) { return void toast.error(e instanceof Error ? e.message : String(e)); } }
    const parsed = parseRemoteAddressesInput(form.remoteAddressesText); if (parsed.error) return void toast.error(parsed.error);
    if (!form.name || !parsed.targets.length || (!isFgMode && !form.hostId)) return void toast.error(t("请填写规则名称与至少一个有效的远程地址（格式：地址:端口）"));
    const [primary, ...extra] = parsed.targets, multi = extra.length > 0, submitFt = multi && canAutoGost ? "gost" : effRouteFt;
    const err = isFgMode && !form.forwardGroupId ? routePrompt(form.routeMode) : form.routeMode === "local" && !canUseLocal ? t("暂无可用端口转发资源") : form.routeMode === "chain" ? t("暂无可用转发链") : form.routeMode === "group" ? t("暂无可用转发组") : form.routeMode === "tunnel" && !canUseGost ? t("当前账号没有隧道转发权限") : form.routeMode === "tunnel" && !form.tunnelId ? t("请选择要使用的隧道") : (form.routeMode === "local" && !isProtoEnabled(submitFt)) || (form.routeMode === "tunnel" && !isProtoEnabled(getTunProtoKey(selectedTunnel))) || (isFgMode && !isProtoEnabled(submitFt)) ? unsupportedTitle : !isValidPort(form.sourcePort, !editingId) ? t(editingId ? "源端口必须在 1-65535 之间" : "源端口必须为 0 或 1-65535，0 表示随机分配") : !isValidPort(primary.targetPort) ? t("目标端口必须在 1-65535 之间") : multi && !canUseMb ? (mbDisabledText || t("当前转发方式仅支持单个远程地址")) : multi && failoverStrategyUnsupported ? (tunnelUdpIpHashUnsupported ? t("Realm TCP / JustForward 隧道的 UDP 多目标转发无法在出口保留客户端源 IP，不支持 IP 哈希策略，请切换其他负载策略或改用 GOST 隧道") : t("当前转发引擎不支持所选负载策略，请切换为支持的策略")) : !isFgMode && portStatus === "used" ? t("源端口已被占用，请更换端口或使用随机分配") : !editingId && !isFgMode && form.sourcePort > 0 && portStatus !== "available" ? t("请等待端口可用后再保存") : null;
    if (err) return void toast.error(err);
    if (kernelWarn) toast.warning(kernelWarn, { duration: 7000 });
    if (editingId && editOrigProto === "both" && form.protocol !== "both" && !(await confirmDialog({ title: t("确认缩小协议范围"), description: t("当前规则同时转发 TCP 和 UDP。保存后将只保留 {0}，另一协议的监听会被停止。", [form.protocol.toUpperCase()]), confirmText: t("继续保存") }))) return;
    const payload = { ...BASE_GOST, hostId: isFgMode ? undefined : form.hostId!, name: form.name, forwardType: submitFt, justforwardTcpMode: submitFt === "justforward" ? normalizeJustForwardTcpMode(isFgMode ? selectedFg?.justforwardTcpMode : form.justforwardTcpMode) : ("sockmap" as const), protocol: form.protocol, tunnelId: form.routeMode === "tunnel" ? form.tunnelId : null, forwardGroupId: isFgMode ? form.forwardGroupId : null, sourcePort: form.sourcePort, targetIp: primary.targetIp, targetPort: primary.targetPort, telegramErrorNotifyEnabled: false, failoverEnabled: multi, failoverStrategy: form.failoverStrategy || "fallback", failoverTargets: multi ? extra : [], failoverSeconds: form.failoverSeconds || 60, recoverSeconds: form.recoverSeconds || 120, autoFailback: form.autoFailback, udpExpectReply: multi && mbEngines.includes("justforward") && (form.failoverStrategy || "fallback") === "fallback" && form.protocol !== "tcp" && !!form.udpExpectReply, ...limitPayload };
    editingId ? updateMut.mutate({ id: editingId, ...payload }) : createMut.mutate({ userId: createOwnerUserId, ...payload });
  };
  const isPending = createMut.isPending || updateMut.isPending;
  const filterCacheScope = isAdmin ? `admin-${user?.id || "self"}-${filterUser}` : `user-${user?.id || "self"}`;
  const catCacheKey = useMemo(() => encodeURIComponent(JSON.stringify([filterCacheScope, ruleSearch.trim()])), [filterCacheScope, ruleSearch]);
  const cachedCatCounts = useMemo(() => readCachedRuleCategoryCounts(catCacheKey), [catCacheKey]);
  const liveCatCounts = useMemo<RuleCategoryCounts>(() => (rulePageQuery.data?.categoryCounts ? normalizeRuleCategoryCounts(rulePageQuery.data.categoryCounts) : EMPTY_RULE_CATEGORY_COUNTS), [rulePageQuery.data?.categoryCounts]);
  const hasFreshCat = rulePageQuery.data?.categoryCounts !== undefined && !rulePageQuery.isPlaceholderData;
  useEffect(() => { if (hasFreshCat) writeCachedRuleCategoryCounts(catCacheKey, liveCatCounts); }, [hasFreshCat, liveCatCounts, catCacheKey]);
  const catReady = hasFreshCat || !!cachedCatCounts, catCounts = hasFreshCat ? liveCatCounts : (cachedCatCounts || EMPTY_RULE_CATEGORY_COUNTS);
  const categoryItems = useMemo<SlidingTabItem<RuleCategory>[]>(() => [{ value: "all", label: t("全部"), icon: GridFourIcon, badge: catReady ? catCounts.all : null }, { value: "tunnel", label: desktopRuleTypeLabels.tunnel, icon: GraphIcon, badge: catReady ? catCounts.tunnel : null }, { value: "local", label: desktopRuleTypeLabels.local, icon: ArrowsLeftRightIcon, badge: catReady ? catCounts.local : null }], [language, catCounts, catReady]);
  const visibleRuleIds = useMemo(() => Array.from(new Set(filteredRules.map((r: any) => Number(r.id)).filter((id: number) => Number.isInteger(id) && id > 0))).sort((a, b) => a - b), [filteredRules]);
  const selfTestDetail = selfTestRule ? ruleById.get(Number(selfTestRule.id)) || null : null;
  const selfTestAddr = String(selfTestDetail?.targetIp || "").trim() ? normAddrKey(selfTestDetail?.targetIp) : "";
  const { data: targetGeoRows } = trpc.rules.targetGeoBatch.useQuery({ targets: selfTestAddr ? [selfTestAddr] : [] }, { enabled: !!selfTestAddr, staleTime: 86_400_000, refetchOnWindowFocus: false });
  const targetGeoByAddr = useMemo(() => { const m = new Map<string, any>(); for (const r of targetGeoRows || []) if ((r as any)?.target && (r as any).geo) m.set(normAddrKey((r as any).target), (r as any).geo); return m; }, [targetGeoRows]);
  const trafficPollOpts = { refetchInterval: adaptivePollingInterval(pollingInterval("normal")), refetchIntervalInBackground: false, staleTime: 5000, refetchOnWindowFocus: false, placeholderData: (p: any) => p };
  const { data: totalTrafficSummary } = trpc.rules.trafficSummary.useQuery({ hours: 24, range: "total", ruleIds: visibleRuleIds }, { enabled: visibleRuleIds.length > 0, ...trafficPollOpts });
  const { data: dailyTrafficSummary, isFetched: dailyFetched } = trpc.rules.trafficSummary.useQuery({ hours: 24, range: "24h", ruleIds: visibleRuleIds }, { enabled: visibleRuleIds.length > 0, ...trafficPollOpts });
  const resetTrafficMut = trpc.rules.resetTraffic.useMutation({
    onSuccess: async (data, vars) => {
      invalidateRuleProbes(resolveResetTrafficAffectedRuleIds(data, vars, visibleRuleIds)); clearRuleTrafficStatCaches();
      await Promise.all([utils.rules.listSummary.invalidate(), utils.rules.listPage.invalidate(), utils.rules.list.invalidate(), utils.rules.tcpingSeries.invalidate(), utils.rules.trafficSummary.invalidate(), utils.rules.traffic.invalidate(), utils.rules.trafficSeries.invalidate(), utils.dashboard.trafficTotals.invalidate(), utils.dashboard.trafficSeries.invalidate(), utils.dashboard.trafficBreakdown.invalidate()]);
      setResettingKey(null); toast.success(t("规则统计数据已重置"));
    },
    onError: (e) => { setResettingKey(null); toast.error(e.message || t("重置数据失败")); },
  });
  const confirmResetTraffic = async (target: { scope: "all" } | { scope: "rule"; rule: any }) => {
    if (resetTrafficMut.isPending || (target.scope === "all" && ruleScopeTotal === 0)) return;
    const isAll = target.scope === "all", desc = isAll ? t("确认重置{0}的全部规则统计数据？此操作包含其他分页中的规则，不受链路和搜索筛选影响。", [t(filterUser === "all" ? "所有用户" : filterUser === "self" ? "我的规则" : "所选用户")]) : t("确认重置规则 \"{0}\" 的所有统计数据？", [target.rule?.name || ""]);
    if (!(await confirmDialog({ title: t(isAll ? "重置全部规则数据" : "重置规则数据"), description: <div className="space-y-3"><p>{desc}</p><div className="rounded-[8px] border border-border bg-secondary/70 bg-clip-padding p-3 text-xs leading-5 text-pretty text-foreground">{t("这里只清除规则页面展示的统计数据，不会清除用户账户的已用流量配额。")}</div></div>, confirmText: t("确认重置"), tone: "destructive" }))) return;
    setResettingKey(isAll ? "all" : Number(target.rule?.id || 0));
    resetTrafficMut.mutate(isAll ? { scope: "all", userId: isAdmin && filterUser === "all" ? undefined : createOwnerUserId ?? Number(user?.id) } : { scope: "rule", ruleId: Number(target.rule?.id || 0) });
  };
  const totalTrafficRows = visibleRuleIds.length ? (totalTrafficSummary || []) : [], dailyTrafficRows = visibleRuleIds.length ? (dailyTrafficSummary || []) : [];
  const dailyTrafficByRule = useMemo(() => {
    const m = new Map<number, { bytesIn: number; bytesOut: number; connections: number; latestLatencyMs: number | null; latestLatencyIsTimeout: boolean; latestLatencyAt: Date | string | null }>();
    for (const r of dailyTrafficRows) {
      const rid = Number(r.ruleId), p = m.get(rid), ms = r.latestLatencyMs == null ? null : Number(r.latestLatencyMs);
      if (p) { p.bytesIn += Number(r.bytesIn) || 0; p.bytesOut += Number(r.bytesOut) || 0; p.connections += Number(r.connections) || 0; if ((r.latestLatencyAt ? new Date(r.latestLatencyAt).getTime() : 0) > (p.latestLatencyAt ? new Date(p.latestLatencyAt).getTime() : 0)) { p.latestLatencyMs = ms; p.latestLatencyIsTimeout = !!r.latestLatencyIsTimeout; p.latestLatencyAt = r.latestLatencyAt || null; } }
      else m.set(rid, { bytesIn: Number(r.bytesIn) || 0, bytesOut: Number(r.bytesOut) || 0, connections: Number(r.connections) || 0, latestLatencyMs: ms, latestLatencyIsTimeout: !!r.latestLatencyIsTimeout, latestLatencyAt: r.latestLatencyAt || null });
    }
    return m;
  }, [dailyTrafficRows]);
  useEffect(() => {
    if (dailyTrafficSummary === undefined) return;
    updateRuleProbeCache(user?.id, dailyTrafficByRule);
    let released = false;
    for (const rid of invProbeIdsRef.current) if (hasRuleProbeAfterInvalidation(user?.id, rid, dailyTrafficByRule.get(rid))) { invProbeIdsRef.current.delete(rid); released = true; }
    if (released) setProbeRev((r) => r + 1);
  }, [dailyTrafficSummary, dailyTrafficByRule, user?.id]);
  const stableProbeByRule = useMemo(() => buildStableRuleProbeMap(user?.id, visibleRuleIds, dailyTrafficByRule, Date.now(), invProbeIdsRef.current), [probeRev, dailyTrafficByRule, user?.id, visibleRuleIds]);
  const statusSnapshotReady = !filteredRules.length || (dailyFetched && (!filteredRules.some((r: any) => Number(r.forwardGroupId || 0) > 0) || fgFetched || fgError));
  const totalTrafficByRule = useMemo(() => { const m = new Map<number, { bytesIn: number; bytesOut: number; connections: number }>(); for (const r of totalTrafficRows) { const rid = Number(r.ruleId), e = m.get(rid) || { bytesIn: 0, bytesOut: 0, connections: 0 }; e.bytesIn += Number(r.bytesIn) || 0; e.bytesOut += Number(r.bytesOut) || 0; e.connections += Number(r.connections) || 0; m.set(rid, e); } return m; }, [totalTrafficRows]);
  const dailyTotals = ruleSummary?.dailyTraffic || sumTraffic(dailyTrafficRows), totalTotals = ruleSummary?.totalTraffic || sumTraffic(totalTrafficRows);
  const sortedRules = useMemo(() => [...filteredRules].sort((a, b) => {
    if (ruleCategory === "all") { const cmp = (SORT_RANK.get(getRuleCat(a, forwardGroupById)) ?? 99) - (SORT_RANK.get(getRuleCat(b, forwardGroupById)) ?? 99); if (cmp) return cmp; }
    const as = Number.isFinite(Number(a.sortOrder)) ? Number(a.sortOrder) : Number.MAX_SAFE_INTEGER, bs = Number.isFinite(Number(b.sortOrder)) ? Number(b.sortOrder) : Number.MAX_SAFE_INTEGER;
    return as !== bs ? as - bs : (new Date(b.createdAt || 0).getTime() - new Date(a.createdAt || 0).getTime()) || (Number(b.id || 0) - Number(a.id || 0));
  }), [filteredRules, forwardGroupById, ruleCategory]);
  const ruleOrder = useOptimisticSortableOrder({ items: sortedRules, getId: (r: any) => Number(r.id) });
  const trafficCacheScope = [filterCacheScope, filterResource, ruleCategory, ruleSearch.trim() || "search-all"].join("."), trafficLastScope = isAdmin ? `admin-${user?.id || "self"}` : `user-${user?.id || "self"}`;
  const hasFilter = (isAdmin && filterUser !== "self") || filterResource !== "all" || ruleCategory !== "all" || ruleSearch.trim().length > 0;
  const headerLoading = isLoading || !rules || !dataReady, totalsLoading = headerLoading || sumLoading || sumPlaceholder;
  const activeCount = Math.max(0, Number(pageMeta.activeItems) || 0), filteredTotal = Math.max(0, Number(pageMeta.totalItems) || 0);
  const pagination = useServerPagination(ruleOrder.items, filteredTotal, pageReq, { pageSize: rulePageSize, isReady: !isLoading && !!rulePageQuery.data }), pagedRules = pagination.items;
  const sortingOn = ruleCategory !== "all" && (filterResource === "all" || filterResource === ruleCategory) && (isAdmin || !pagedRules.some(isAdminManagedRule)) && !ruleSearch.trim() && (!isAdmin || filterUser !== "all");
  const sortableItems = useMemo(() => (sortingOn ? pagedRules.filter((r: any) => !r.forwardGroupRuleId && !r.forwardGroupMemberId) : []), [pagedRules, sortingOn]);
  const ruleSortable = useSortableReorder({ items: sortableItems, getId: (r: any) => Number(r.id), disabled: !(sortingOn && !rulePageQuery.isPlaceholderData) || reorderMut.isPending || sortableItems.length < 2, onReorder: (next) => { if (ruleCategory === "all") return; const reqId = ruleOrder.begin(next); reorderMut.mutate({ category: ruleCategory, ids: next.map((r: any) => Number(r.id)), startIndex: (pagination.currentPage - 1) * pagination.pageSize }, { onError: () => ruleOrder.release(reqId), onSettled: () => ruleOrder.resync(reqId, () => invalidateRuleQueries()) }); } });
  const ruleGroups = useMemo(() => { const gs = (["local", "tunnel", "chain", "group"] as const).map((type) => ({ type, label: desktopRuleTypeLabels[type], rules: [] as any[] })); const m = new Map(gs.map((g) => [g.type, g])); pagedRules.forEach((r: any) => m.get(getRuleCat(r, forwardGroupById))?.rules.push(r)); return gs.filter((g) => g.rules.length > 0); }, [forwardGroupById, language, pagedRules]);
  const groupCards = ruleCategory === "all", canSelRule = useCallback((r: any) => !r?.forwardGroupRuleId && !r?.forwardGroupMemberId, []);
  const syncAdminIds = useCallback((items: readonly any[] | undefined) => {
    if (!items?.length) return;
    setFetchedAdminIds((prev) => { let next: Set<number> | null = null; for (const r of items) { const id = Number(r?.id); if (!Number.isInteger(id) || id <= 0) continue; const am = isAdminManagedRule(r), has = (next ?? prev).has(id); if (am !== has) { next ??= new Set(prev); am ? next.add(id) : next.delete(id); } } return next ?? prev; });
  }, []);
  useEffect(() => { syncAdminIds(pagedRules); }, [pagedRules, syncAdminIds]);
  useEffect(() => { if (fullRulesQuery.data && !fullRulesQuery.isPlaceholderData) { syncAdminIds(fullRulesQuery.data as any[]); setSelectedRuleIds((p) => updateSelIds(p, { type: "prune", validIds: new Set((fullRulesQuery.data as any[]).map((r: any) => Number(r.id))) })); } }, [fullRulesQuery.data, fullRulesQuery.isPlaceholderData, syncAdminIds]);
  const adminManagedIdSet = useMemo(() => { const ids = new Set<number>(fetchedAdminIds); for (const list of [fullRulesQuery.data as any[] | undefined, pagedRules]) for (const r of list || []) { const id = Number(r?.id); if (Number.isInteger(id) && id > 0) isAdminManagedRule(r) ? ids.add(id) : ids.delete(id); } return ids; }, [fetchedAdminIds, fullRulesQuery.data, pagedRules]);
  const writableSelIds = useMemo(() => (isAdmin ? selectedRuleIds : selectedRuleIds.filter((id) => !adminManagedIdSet.has(id))), [adminManagedIdSet, isAdmin, selectedRuleIds]);
  const selRuleIdSet = useMemo(() => new Set(selectedRuleIds), [selectedRuleIds]);
  const selectablePageIds = useMemo(() => pagedRules.filter(canSelRule).map((r: any) => Number(r.id)).filter((id: number) => Number.isInteger(id) && id > 0), [pagedRules, canSelRule]);
  const allPageSel = selectablePageIds.length > 0 && selectablePageIds.every((id: number) => selRuleIdSet.has(id)), somePageSel = selectablePageIds.some((id: number) => selRuleIdSet.has(id));
  useEffect(() => {
    const pd = rulePageQuery.data; if (!pd || rulePageQuery.isPlaceholderData) return;
    const curIds = new Set(((pd.items || []) as any[]).filter(canSelRule).map((r: any) => Number(r.id)).filter((id: number) => Number.isInteger(id) && id > 0));
    const prev = prevPageIdsRef.current, curPage = Number(pd.page || pageReq.page); prevPageIdsRef.current = { key: filterKey, page: curPage, ids: curIds };
    if (Number(pd.scopeTotalItems || 0) === 0) return void setSelectedRuleIds((p) => (p.length ? [] : p));
    if (!hasFilter && Number(pd.totalPages || 1) <= 1) return void setSelectedRuleIds((p) => updateSelIds(p, { type: "prune", validIds: curIds }));
    if (prev && prev.key === filterKey && prev.page === curPage) { const vanished = Array.from(prev.ids).filter((id) => !curIds.has(id)); if (vanished.length) setSelectedRuleIds((p) => updateSelIds(p, { type: "deselect", ids: vanished })); }
  }, [canSelRule, hasFilter, filterKey, rulePageQuery.data, rulePageQuery.isPlaceholderData, pageReq.page]);
  const toggleSelIds = useCallback((ids: number[], checked: boolean) => { setSelectedRuleIds((p) => { if (!checked) return updateSelIds(p, { type: "deselect", ids }); const r = selectPageIds(p, ids); if (r.capped) toast.info(t("单次最多选择 500 条规则")); return r.ids; }); }, []);
  const handleSelectAllFiltered = async () => {
    if (selectingAll || inlineBusy || copyWorking) return;
    if (filteredTotal <= selectablePageIds.length) { setSelectedRuleIds(selectablePageIds.slice(0, MAX_BATCH_SEL)); if (selectablePageIds.length > MAX_BATCH_SEL) toast.info(t("单次最多选择 500 条规则，已选前 500 条")); return; }
    const reqId = ++selAllRef.current; setSelectingAll(true);
    try {
      const collected: number[] = [], fetched: any[] = [], seen = new Set<number>(); let page = 1, totalPages = 1, totalItems = filteredTotal;
      while (page <= totalPages && page <= 5 && collected.length < MAX_BATCH_SEL) {
        const res = await utils.rules.listPage.fetch({ ...(effectiveRulesQuery || {}), page, pageSize: 100, resourceType: pageRes.type, resourceId: pageRes.id, category: ruleCategory, search: ruleSearch });
        if (selAllRef.current !== reqId) return;
        totalPages = Math.max(1, Number(res?.totalPages || 1)); totalItems = Math.max(totalItems, Number(res?.totalItems || 0));
        for (const item of (res?.items || []) as any[]) { const id = Number(item.id); if (!canSelRule(item) || !Number.isInteger(id) || id <= 0 || seen.has(id)) continue; seen.add(id); collected.push(id); fetched.push(item); if (collected.length >= MAX_BATCH_SEL) break; }
        page += 1;
      }
      if (selAllRef.current !== reqId) return;
      syncAdminIds(fetched); setSelectedRuleIds(collected);
      if (totalItems > MAX_BATCH_SEL) toast.info(t("单次最多选择 500 条规则，已选前 500 条"));
    } catch { if (selAllRef.current === reqId) toast.error(t("获取匹配规则失败，请稍后重试")); } finally { if (selAllRef.current === reqId) setSelectingAll(false); }
  };
  const hostName = (hid: number) => hostById.get(hid)?.name || t("主机 #{0}", [hid]);
  const portRangeTextOf = (i: any) => { const s = Number(i?.portRangeStart || 0), e = Number(i?.portRangeEnd || 0); return s > 0 && e > 0 ? `${s}-${e}` : ""; };
  const multBadge = (v: unknown) => <span className={cn("inline-flex h-5 shrink-0 items-center rounded-[4px] border bg-clip-padding px-2 font-mono text-[10px] font-normal leading-none tabular-nums [text-box:trim-both_cap_alphabetic]", GREEN_PILL_CLS)}>{formatTrafficMultiplier(v)}</span>;
  const availDot = (s: string | undefined) => <span className={cn("size-2 shrink-0 rounded-full", AVAIL_DOT[s || ""] || "bg-muted-foreground/30")} aria-hidden="true" />;
  const tunName = (tun: any) => String(tun?.name || t("隧道 #{0}", [tun?.id || "-"]));
  const tunText = (tun: any) => [tunName(tun), getTunDisp(tun).shortLabel, portRangeTextOf(tun), formatTrafficMultiplier(tun?.trafficMultiplier)].filter(Boolean).join(" / ");
  const renderTunOpt = (tun: any) => { const av = tunnelAvailabilityById.get(Number(tun?.id || 0)), st = availLabel(av?.status, av?.message), pr = portRangeTextOf(tun); return <span className="inline-flex min-w-0 items-center gap-2" title={`${st} / ${tunText(tun)}`}>{availDot(av?.status)}<span className="min-w-0 truncate">{tunName(tun)}</span><span className="inline-flex h-5 shrink-0 items-center rounded-[4px] border border-border bg-secondary bg-clip-padding px-2 text-[11px] font-medium leading-none text-foreground [text-box:trim-both_cap_alphabetic]">{getTunDisp(tun).shortLabel}</span>{pr && <span className="inline-flex h-5 shrink-0 items-center rounded-[4px] border border-border bg-background/60 bg-clip-padding px-2 font-mono text-[11px] tabular-nums leading-none text-muted-foreground [text-box:trim-both_cap_alphabetic]">{pr}</span>}{multBadge(tun?.trafficMultiplier)}<span className="sr-only">{st}</span></span>; };
  const fgName = (g: any) => String(g?.name || `${fgRouteLabel(g)} #${g?.id || "-"}`);
  const fgText = (g: any) => (isChainGroup(g) || normFgMode(g) === "port" ? [fgName(g), formatTrafficMultiplier(g?.trafficMultiplier)].join(" / ") : t("{0} / {1} / {2} 成员{3}", [fgName(g), fgKindLabel(g), g?.members?.length || 0, ""]));
  const fgStatus = useCallback((g: any) => groupAvailabilityById.get(Number(g?.id || 0))?.status || ("unavailable" as const), [groupAvailabilityById]);
  const resolveVisualStatus = useCallback((rule: any) => {
    if (rule.ruleLimitReason) return { state: "disabled" as const, title: t(rule.ruleLimitReason === "expired" ? "规则已到期" : "规则流量额度已用尽") };
    const latest = stableProbeByRule.get(Number(rule.id)), g = rule.forwardGroupId ? forwardGroupById.get(Number(rule.forwardGroupId)) : null, rt = g ? groupRuntimeByRuleId.get(Number(rule.id)) : null;
    const rawGs = rule.forwardGroupId ? (g ? fgStatus(g) : fgFetched || fgError ? "unavailable" : "pending") : "available";
    return resolveForwardRuleVisualStatus({ ruleEnabled: !!rule.isEnabled, ruleRunning: !!rule.isRunning, resourceAccessAllowed: rule.resourceAccessAllowed, groupEnabled: rule.forwardGroupId ? g?.isEnabled !== false : true, groupConfigStatus: rawGs === "degraded" ? "available" : rawGs, runtimeStatus: rt?.status, runningCount: rt?.runningRuleCount, expectedCount: rt?.expectedRuleCount, latestLatencyMs: latest?.latestLatencyMs, latestLatencyIsTimeout: latest?.latestLatencyIsTimeout, latestLatencyAt: latest?.latestLatencyAt });
  }, [forwardGroupById, fgError, fgFetched, fgStatus, groupRuntimeByRuleId, stableProbeByRule]);
  const visualStatuses = useMemo(() => {
    const map = new Map<number, { current: ReturnType<typeof resolveForwardRuleVisualStatus>; display: ReturnType<typeof resolveForwardRuleVisualStatus>; lastKnown: RuleVisualStatusSnapshot | null; invalidated: boolean }>();
    const cached = readRuleStatusSnapshots(user?.id, filteredRules.map((r: any) => Number(r?.id || 0)).filter((id: number) => Number.isInteger(id) && id > 0));
    for (const r of filteredRules) { const id = Number(r?.id || 0); if (!Number.isInteger(id) || id <= 0) continue; const cur = resolveVisualStatus(r), inv = invProbeIdsRef.current.has(id), lk = inv ? null : cached.get(id) || null; map.set(id, { current: cur, lastKnown: lk, invalidated: inv, display: preferLastKnownForwardRuleVisualStatus(cur, lk) }); }
    return map;
  }, [filteredRules, language, resolveVisualStatus, probeRev, user?.id]);
  const hasCachedStatus = useMemo(() => Array.from(visualStatuses.values()).some((i) => !!i.lastKnown), [visualStatuses]);
  const effectiveCols = useAutoFitTableColumns({ tableRef: ruleTableRef, columns: tableLayout.columns, userWidths: tableLayout.layout.widths, deps: [isLoading, statusSnapshotReady, hasCachedStatus, effectiveViewMode, pagedRules, groupCards, collapsed, hosts, tunnels, forwardGroups, users, totalTrafficByRule.size, dailyTrafficByRule.size, stableProbeByRule.size, user?.role] });
  useEffect(() => {
    if (!user?.id || !visualStatuses.size) return;
    const snaps = new Map<number, { state: ReturnType<typeof resolveForwardRuleVisualStatus>["state"]; title: string }>();
    visualStatuses.forEach(({ current, lastKnown, invalidated }, id) => { if (!invalidated && !(current.state === "pending" && lastKnown) && !(lastKnown && lastKnown.state === current.state && lastKnown.title === current.title)) snaps.set(id, { state: current.state, title: current.title }); });
    if (snaps.size) writeRuleStatusSnapshots(user.id, snaps);
  }, [visualStatuses, user?.id]);
  const renderFgOpt = (g: any) => { const m = normFgMode(g), s = fgStatus(g), st = availLabel(s); return <span className="inline-flex min-w-0 items-center gap-2" title={`${st} / ${fgText(g)}`}>{availDot(s)}<span className="min-w-0 truncate">{fgName(g)}</span>{(isChainGroup(g) || m === "port") && multBadge(g?.trafficMultiplier)}{m === "failover" && <span className="inline-flex h-5 shrink-0 items-center rounded-[4px] border border-border bg-background/60 bg-clip-padding px-2 font-mono text-[11px] tabular-nums leading-none text-muted-foreground [text-box:trim-both_cap_alphabetic]">{Number(g?.members?.length || 0)}{t(" 成员")}</span>}<span className="sr-only">{st}</span></span>; };
  const renderTunRoute = (tun: any, compact = false) => {
    const hopIds = getTunnelHopIds(tun), eg = Number(tun?.exitGroupId || 0) > 0 ? forwardGroupById.get(Number(tun.exitGroupId)) : null;
    const egName = eg ? fgName(eg) : "", exitNames = egName ? getTunnelExitNames(tun, hostById) : [];
    return <div className={cn("flex min-w-0 items-center gap-2 text-xs", compact ? "flex-wrap" : "whitespace-nowrap")} title={getTunnelRouteText(tun, hostById, egName)}>{hopIds.map((hid: number, i: number) => { const isEg = !!egName && i === hopIds.length - 1; return <Fragment key={`${tun?.id || "t"}-${hid}-${i}`}>{i > 0 && <ArrowRightIcon className="h-3 w-3 shrink-0" />}<span className={isEg ? (compact ? "min-w-0 max-w-full break-words" : "min-w-0 truncate") : (compact ? "max-w-[8rem] truncate" : "truncate")}>{isEg ? <>{egName}{exitNames.length > 0 && <span className="text-muted-foreground">{t("；出口：")}{exitNames.join(" / ")}</span>}</> : tunnelHopHostName(tun, hid, hostById)}</span></Fragment>; })}</div>;
  };
  const getEntryHost = useCallback((r: any) => hostById.get(Number(r.hostId)) || (() => { const tun = r.tunnelId ? tunnelById.get(Number(r.tunnelId)) : null; return tun && Number(tun.entryHostId) === Number(r.hostId) ? tun.entryHost || null : null; })(), [hostById, tunnelById]);
  const selfTestNodeData = useMemo(() => {
    const meta: Record<string, any> = {}, rule = selfTestDetail;
    if (!rule) return { nodeMeta: meta, sourceLabel: selfTestRule?.name || t("源节点"), targetLabel: selfTestRule?.name || t("目标"), plannedSegments: [] as LinkTestPlannedSegment[] };
    const rg = rule.forwardGroupId ? forwardGroupById.get(Number(rule.forwardGroupId)) : null, rm = rg && !isChainGroup(rg) ? forwardGroupRouteMembers(rg)[0] : null;
    const tid = Number(rule.tunnelId || rm?.tunnelId || 0), tun = tid ? tunnelById.get(tid) : null, hMap = addTunnelHostNodeMeta(meta, tun, hosts), hOf = (id: number) => hMap.get(Number(id));
    const entryMs = (g: any) => (g && normFgMode(g) === "entry" ? enabledHostMembers(g) : []);
    const chainEms = entryMs(rg && isChainGroup(rg) && Number(rg.entryGroupId || 0) > 0 ? forwardGroupById.get(Number(rg.entryGroupId)) : null);
    const tunEms = entryMs(tun && Number(tun.entryGroupId || 0) > 0 ? (forwardGroupById.get(Number(tun.entryGroupId)) || tun.entryGroup) : null);
    const tunEmById = new Map<number, any>(tunEms.filter((m: any) => Number(m?.hostId || 0) > 0).map((m: any) => [Number(m.hostId), m]));
    const lblOf = (id: number) => hostDisplayName(hOf(id)) || String(tunEmById.get(Number(id))?.name || tunEmById.get(Number(id))?.remark || "").trim() || (tun ? tunnelHopHostName(tun, id, hostById) : "") || t("主机 #{0}", [id]);
    const routeIds = ruleRouteHostIds(rule, tunnelById, forwardGroupById), srcH = hOf(Number(routeIds[0] || rule.hostId || 0)) || getEntryHost(rule), exitH = hOf(Number(routeIds.at(-1) || 0));
    routeIds.forEach((id: number, i: number) => addHostNodeMeta(meta, hOf(id), [i === 0 ? "入口" : "", i === routeIds.length - 1 ? "出口" : "", tun ? lblOf(id) : "", tun ? tunnelHopHostName(tun, id, hostById) : "", `主机${id}`, `主机 #${id}`]));
    if (srcH) addHostNodeMeta(meta, srcH, ["入口", "源节点"]);
    chainEms.forEach((m: any) => addHostNodeMeta(meta, hOf(Number(m.hostId || 0)), ["入口", "源节点", `主机${m.hostId || ""}`, `主机 #${m.hostId || ""}`]));
    tunEms.forEach((m: any) => { const id = Number(m.hostId || 0); addHostNodeMeta(meta, hOf(id), ["入口", "源节点", lblOf(id), m.entryAddress, `主机${id || ""}`, `主机 #${id || ""}`]); });
    if (exitH) addHostNodeMeta(meta, exitH, ["出口"]);
    const targetIp = String(rule.targetIp || "").trim(), targetText = formatAddressWithPort(targetIp || "-", Number(rule.targetPort || 0) || "-") || t("目标");
    const ruleLabel = String(rule.name || selfTestRule?.name || t("规则 #{0}", [rule.id || "-"])).trim(), targetH = findHostByAddress(hosts, targetIp);
    if (targetH) addHostNodeMeta(meta, targetH);
    addNodeMetaAliases(meta, [ruleLabel, targetIp, targetText, `目标 ${targetText}`, `目标 ${targetIp}:${rule.targetPort || "-"}`, "目标", t("目标"), "目的节点", t("目的节点")], targetH ? { ...hostNodeMeta(targetH), label: ruleLabel } : targetGeoNodeMeta(ruleLabel, targetIp || targetText, targetGeoByAddr.get(normAddrKey(targetIp))));
    if (rg?.groupMode === "port") {
      const seen = new Set<number>(), portEntries = enabledHostMembers(rg).filter((m: any) => m.memberType === "host").flatMap((m: any) => { const hid = Number(m.hostId); if (!(hid > 0) || seen.has(hid)) return []; seen.add(hid); const h = hostById.get(hid) || m.host || { id: hid }; return [{ hostId: hid, host: h, label: String(h.name || t("主机 #{0}", [hid])) }]; });
      if (portEntries.length) return { nodeMeta: meta, sourceLabel: portEntries.map((e) => e.label).join(" / "), targetLabel: ruleLabel, plannedSegments: portEntries.map((e) => { addHostNodeMeta(meta, e.host, [e.label, `主机 #${e.hostId}`, `主机${e.hostId}`]); return { from: e.label, to: ruleLabel, fromHostId: e.hostId, toHostId: Number(targetH?.id || 0) || null, hopIndex: 0, hopCount: 1, fromMeta: meta[e.label], toMeta: meta[ruleLabel] }; }) };
    }
    const routeHosts = routeIds.map((id: number) => hOf(id)).filter(Boolean), segs: LinkTestPlannedSegment[] = [];
    const isChain = !!rg && isChainGroup(rg), hops = Math.max(0, routeIds.length - 1), pathHops = isChain ? (chainEms.length ? 1 : 0) + hops + 1 : hops;
    if (chainEms.length && routeHosts[0]) chainEms.forEach((em: any) => { const ehId = Number(em.hostId || 0), eh = hOf(ehId); segs.push({ from: hostDisplayName(eh) || t("入口主机 #{0}", [em.hostId || "-"]), to: hostDisplayName(routeHosts[0]), fromHostId: ehId || null, toHostId: Number(routeIds[0] || 0) || null, hopIndex: 0, hopCount: pathHops, fromMeta: meta[hostDisplayName(eh)] || meta[String(em.hostId || "")], toMeta: meta[hostDisplayName(routeHosts[0])] }); });
    const tLat = [tun?.latestLatencyMs, tun?.lastLatencyMs].find((v): v is number => typeof v === "number" && Number.isFinite(v)) ?? null, tTo = !!tun?.latestLatencyIsTimeout || (tun?.lastTestStatus === "failed" && tLat === null);
    const metaOf = (id: number) => meta[hostDisplayName(hOf(id))] || meta[lblOf(id)] || meta[String(id)] || undefined;
    const mkSeg = (fromId: number, toId: number, fb: boolean, hi: number): LinkTestPlannedSegment => ({ from: lblOf(fromId), to: lblOf(toId), fromHostId: fromId || null, toHostId: toId || null, hopIndex: hi, hopCount: pathHops, fromMeta: metaOf(fromId), toMeta: metaOf(toId), success: fb && tLat !== null ? true : fb && tTo ? false : undefined, latencyMs: fb && tLat !== null ? tLat : null, message: fb && tTo ? t("隧道段失败") : null, method: null, pending: false });
    const uniq = (ids: number[]) => Array.from(new Set(ids.filter((id) => Number.isFinite(id) && id > 0)));
    const tunEntryIds = tun ? uniq([Number(routeIds[0] || tun.entryHostId || 0), ...(tunEms.length ? tunEms.map((m: any) => Number(m?.hostId || 0)) : Array.isArray(tun.entryHostIds) ? tun.entryHostIds.map(Number) : [])]) : [];
    const tunExitIds = !!tun && (tun.loadBalanceEnabled === true || Number(tun.loadBalanceEnabled) === 1) && String(tun.loadBalanceStrategy || "").trim().toLowerCase() !== "none" && routeIds.length === 2 ? uniq([Number(routeIds.at(-1) || tun.exitHostId || 0), ...(Array.isArray(tun.loadBalanceExits) ? tun.loadBalanceExits.filter((i: any) => i?.isEnabled == null || i?.isEnabled === true || Number(i?.isEnabled) === 1).map((i: any) => Number(i?.hostId || i?.host?.id || 0)) : [])]) : [];
    const hasME = !!tun && tunEntryIds.length > 1, hasMX = tunExitIds.length > 1;
    if (hasMX) (hasME ? tunEntryIds : uniq([Number(routeIds[0] || tun.entryHostId || 0)])).forEach((e) => tunExitIds.forEach((x) => { if (e !== x) segs.push(mkSeg(e, x, false, 0)); }));
    else if (hasME) { const eSet = new Set(tunEntryIds), rest = routeIds.filter((id: number) => !eSet.has(Number(id))), nxt = Number(rest[0] || routeIds.at(-1) || tun.exitHostId || 0); if (nxt > 0) tunEntryIds.forEach((e) => { if (e !== nxt) segs.push(mkSeg(e, nxt, false, 0)); }); for (let i = 0; i < rest.length - 1; i++) segs.push(mkSeg(Number(rest[i]), Number(rest[i + 1]), false, i + 1)); }
    else for (let i = 0; i < routeIds.length - 1; i++) segs.push(mkSeg(Number(routeIds[i]), Number(routeIds[i + 1]), routeIds.length === 2, i + (chainEms.length ? 1 : 0)));
    const pushExit = (from: string, fromHostId: number, fromMeta: any) => segs.push({ from, to: ruleLabel, fromHostId: fromHostId || null, toHostId: Number(targetH?.id || 0) || null, hopIndex: isChain ? Math.max(0, pathHops - 1) : null, hopCount: isChain ? pathHops : null, fromMeta, toMeta: meta[ruleLabel] || meta[targetText] || meta[targetIp] });
    if (hasMX) tunExitIds.forEach((x) => pushExit(lblOf(x), x, metaOf(x))); else { const eh = routeHosts.at(-1) || srcH; if (eh) { const n = hostDisplayName(eh); pushExit(n, Number(eh.id || routeIds.at(-1) || 0), meta[n]); } }
    return { nodeMeta: meta, targetLabel: ruleLabel, plannedSegments: segs, sourceLabel: chainEms.length ? chainEms.map((m: any) => hostDisplayName(hOf(Number(m.hostId || 0))) || t("入口主机 #{0}", [m.hostId || "-"])).filter(Boolean).join(" / ") : tunEntryIds.length > 1 ? tunEntryIds.map(lblOf).filter(Boolean).join(" / ") : hostDisplayName(srcH) || getEntryHost(rule)?.name || hostName(Number(rule.hostId)) };
  }, [forwardGroupById, getEntryHost, hostById, hosts, language, selfTestRule?.name, selfTestDetail, targetGeoByAddr, tunnelById]);
  const transferResLabel = (type: RuleTransferScopeType, r: any) => (!r ? "" : type === "local" ? (r.name || t("端口转发 #{0}", [r.id])) : type === "tunnel" ? `${r.name || `#${r.id}`} / ${getTunnelRouteText(r, hostById)}` : (r.name || `#${r.id}`));
  const selExportRes = exportResId ? exportResById.get(Number(exportResId)) || null : null, selImportRes = importResId ? importResById.get(Number(importResId)) || null : null;
  const renderTransferOpt = (type: RuleTransferScopeType, r: any, showStatus = false) => {
    const st = showStatus ? (type === "tunnel" ? tunnelAvailabilityById.get(Number(r?.id || 0))?.status : fgStatus(r)) : undefined;
    const sm = !showStatus ? null : st === "available" ? { l: t("可用"), d: "bg-[#297a3a] dark:bg-[#3dd68c]" } : st === "degraded" || st === "pending" ? { l: t(st === "degraded" ? "部分可用" : "检测中"), d: "bg-foreground/60" } : st === "disabled" ? { l: t("停用"), d: "bg-muted-foreground/50" } : type === "tunnel" ? { l: t("不可用"), d: "bg-destructive" } : { l: t("离线"), d: "bg-muted-foreground/50" };
    const badge = sm ? <span className="inline-flex shrink-0 items-center" title={sm.l}><span className={`size-2 shrink-0 rounded-full ${sm.d}`} aria-hidden="true" /><span className="sr-only">{sm.l}</span></span> : null;
    const title = type === "local" ? (r.name || t("端口转发 #{0}", [r.id])) : (r.name || `#${r.id}`);
    const sub = type === "local" ? (((r?.members || []).filter((m: any) => m?.isEnabled !== false).map((m: any) => m.entryAddress || m.connectHost || (m.hostId ? t("主机 #{0}", [m.hostId]) : t("所属主机"))).join(" / ")) || fgKindLabel(r)) : type === "tunnel" ? getTunnelRouteText(r, hostById) : null;
    return sub ? <div className="flex min-w-0 flex-col gap-1"><span className="flex min-w-0 items-center gap-2">{badge}<span className="truncate">{title}</span></span><span className="truncate text-xs tabular-nums text-muted-foreground">{sub}</span></div> : <span className="flex min-w-0 items-center gap-2">{badge}<span className="truncate">{title}</span></span>;
  };
  const getRulesForScope = useCallback((type: RuleTransferScopeType, rid: string) => { const id = Number(rid); return !Number.isFinite(id) || id <= 0 ? [] : transferSourceRules.filter((r: any) => !r.forwardGroupRuleId && !r.forwardGroupMemberId && getRuleCat(r, forwardGroupById) === type && Number(type === "tunnel" ? r.tunnelId : r.forwardGroupId) === id); }, [forwardGroupById, transferSourceRules]);
  const exportableRules = useMemo(() => getRulesForScope(exportScope, exportResId), [exportScope, exportResId, getRulesForScope]), exportText = useMemo(() => serializeFluxRuleTransferText(exportableRules), [exportableRules]);
  useEffect(() => {
    if (!showExport || exportPickedRef.current || (exportResId && getRulesForScope(exportScope, exportResId).length > 0)) return;
    for (const s of (ruleCategory === "local" ? ["local", "tunnel"] : ["tunnel", "local"]) as RuleTransferScopeType[]) { const m = getTransferRes(s).find((r: any) => getRulesForScope(s, String(r.id)).length > 0); if (m) { setExportScope(s); setExportResId(String(m.id)); return; } }
  }, [exportResId, exportScope, getRulesForScope, getTransferRes, ruleCategory, showExport]);
  const importEntryHid = importScope === "tunnel" ? Number(selImportRes?.entryHostId || 0) : 0;
  const canQueryImportPol = showImport && !!selImportRes && (importScope !== "tunnel" || importEntryHid > 0);
  const importPortPol = trpc.rules.effectivePortPolicy.useQuery(importScope === "tunnel" ? { hostId: importEntryHid, tunnelId: Number(selImportRes?.id || 0), userId: createOwnerUserId } : { forwardGroupId: Number(selImportRes?.id || 0), userId: createOwnerUserId }, { enabled: canQueryImportPol, staleTime: 30_000, refetchOnWindowFocus: false });
  const importPortRangeText = !selImportRes ? "" : localizePortPolicyRangeText(importPortPol.data?.rangeText) || portRangeTextOf(selImportRes) || (canQueryImportPol && importPortPol.isLoading ? t("读取中...") : t("不限制"));
  const importFt: ForwardType = !selImportRes ? "gost" : importScope === "tunnel" ? tunnelRuleForwardType(selImportRes) : fgForwardType(selImportRes, "iptables");
  const importMultiTarget = importFt === "gost" || importFt === "realm" || importFt === "justforward";
  const batchCanAdvance = !copyWorking && batchStep >= 1 && batchStep < batchSteps.length && copySelectedRules.length > 0 && (batchStep === 1 || selCopyTargets.length > 0);
  const handleLoadImportFile = async (e: any) => { const f = e.target.files?.[0]; setImportFileKey((k) => k + 1); if (!f) return; if (Number(f.size || 0) > RULE_TRANSFER_MAX_FILE_SIZE) return void toast.error(t("规则文件不能超过 5 MiB")); try { setImportText((await f.text()).replace(/^\uFEFF/, "")); setImportResults([]); } catch { toast.error(t("文件读取失败，请选择 TXT 文本文件")); } };
  const handleImportRules = async () => {
    if (importingRef.current) return;
    if (!selImportRes) return void toast.error(t("请选择{0}", [scopeLabels[importScope]]));
    const parsed = parseFluxRuleTransferText(importText); if (!parsed.ok) return void toast.error(parsed.error);
    const lineResults: FluxImportLineResult[] = [], execEntries: FluxRuleTransferEntry[] = [];
    for (const i of parsed.items) { if (!i.ok) lineResults.push({ lineNumber: i.lineNumber, line: i.rawLine, success: false, message: i.error }); else if (i.rule.failoverEnabled && !importMultiTarget) lineResults.push({ lineNumber: i.lineNumber, line: i.rawLine, success: false, message: t("{0} 仅支持单个目标地址", [ftLabel(importFt)]) }); else execEntries.push({ lineNumber: i.lineNumber, rawLine: i.rawLine, ...i.rule }); }
    if (!execEntries.length) { setImportResults(lineResults); setImportText(lineResults.map((i) => i.line).join("\n")); return void toast.error(t("没有可执行的有效规则，请根据提示修正后重试")); }
    importingRef.current = true; setImporting(true); setImportResults([]);
    try {
      const rid = Number(importResId), isTun = importScope === "tunnel";
      const res = await runQueuedRules([...execEntries.filter((e) => e.sourcePort > 0), ...execEntries.filter((e) => e.sourcePort <= 0)], "批量导入", (entry) => ({ operation: "create", conflictStrategy: "error", input: { ...BASE_GOST, hostId: isTun ? Number(selImportRes?.entryHostId || 0) : undefined, userId: createOwnerUserId, name: entry.name, forwardType: importFt, protocol: "both" as const, tunnelId: isTun ? rid : null, forwardGroupId: isTun ? null : rid, sourcePort: entry.sourcePort, targetIp: entry.targetIp, targetPort: entry.targetPort, isEnabled: true, failoverEnabled: entry.failoverEnabled, failoverStrategy: "fallback" as const, failoverTargets: entry.failoverEnabled ? entry.failoverTargets : [], failoverSeconds: 60, recoverSeconds: 120, autoFailback: true } }), (r) => r.value);
      for (const r of res) lineResults.push(r.status === "fulfilled" ? { lineNumber: r.item.lineNumber, line: r.item.rawLine, success: true, message: Number(r.value?.sourcePort || r.item.sourcePort || 0) > 0 ? t("创建成功（端口 {0}）", [Number(r.value?.sourcePort || r.item.sourcePort)]) : t("创建成功") } : { lineNumber: r.item.lineNumber, line: r.item.rawLine, success: false, message: batchErr(r.reason) });
      lineResults.sort((a, b) => a.lineNumber - b.lineNumber); setImportResults(lineResults); setImportText(lineResults.filter((i) => !i.success).map((i) => i.line).join("\n"));
      await invalidateRuleQueries({ traffic: true, refetchFull: needsFullList });
    } catch (e: any) { toast.error(t("批量导入处理失败：{0}", [e?.message || t("请检查规则配置")])); } finally { importingRef.current = false; setImporting(false); }
  };
  const handleDownloadExport = () => {
    if (!selExportRes) return void toast.error(t("请选择{0}", [scopeLabels[exportScope]]));
    if (!exportText || !exportableRules.length) return void toast.error(t("当前选择没有可导出的规则"));
    try { downloadTextFile(`justforward-rules-${exportScope}-${sanitizeRuleTransferFilePart(transferResLabel(exportScope, selExportRes))}-${new Date().toISOString().slice(0, 10).replace(/-/g, "")}.txt`, exportText, "text/plain;charset=utf-8"); toast.success(t("已导出 {0} 条规则", [exportableRules.length])); } catch (e: any) { toast.error(e?.message || t("下载失败")); }
  };
  const ruleOwnerName = (r: any) => { const o = userById.get(Number(r.userId)); return o?.name || o?.username || t("用户 #{0}", [r.userId]); };
  const ruleResName = (r: any) => (Number(r?.forwardGroupId || 0) > 0 ? (() => { const g = forwardGroupById.get(Number(r.forwardGroupId)); return g?.name || `${fgRouteLabel(g)} #${r.forwardGroupId}`; })() : Number(r?.tunnelId || 0) > 0 ? tunName(tunnelById.get(Number(r.tunnelId)) || { id: Number(r.tunnelId) }) : (getEntryHost(r)?.name || hostName(Number(r.hostId))));
  const fgMemberLabel = (m: any) => (m.memberType === "host" ? (m.hostId ? hostName(m.hostId) : t("主机成员")) : (() => { const tun = m.tunnelId ? tunnelById.get(Number(m.tunnelId)) : null; return tun ? `${tun.name} / ${getTunnelRouteText(tun, hostById)}` : m.tunnelId ? t("隧道 #{0}", [m.tunnelId]) : t("隧道成员"); })());
  const fgEntryDomain = (g: any) => (g && (isChainGroup(g) || normFgMode(g) === "port") && g.entryGroupId ? String((forwardGroupById.get(Number(g.entryGroupId)) || g.entryGroup)?.domain || "").trim() : "");
  const resolveEntryHost = (hid: unknown, nested?: any) => { const id = Number(hid || 0); return (id > 0 ? hostById.get(id) : null) || nested || null; };
  const tunEntryHost = (tun: any, hid: number) => resolveEntryHost(hid) || (Array.isArray(tun?.entryHosts) ? tun.entryHosts.find((h: any) => Number(h?.id) === hid) : null) || (Array.isArray(tun?.hopHosts) ? tun.hopHosts.find((h: any) => Number(h?.id) === hid) : null) || (Number(tun?.entryHost?.id || 0) === hid ? tun.entryHost : null) || (Number(tun?.exitHost?.id || 0) === hid ? tun.exitHost : null) || (Array.isArray(tun?.entryGroup?.members) ? tun.entryGroup.members.find((m: any) => Number(m?.host?.id || 0) === hid)?.host : null);
  const getTunEntryAddrs = (tun: any, v6 = false): EntryAddress[] => {
    if (!tun) return [];
    const rows: EntryAddress[] = [], eg = Number(tun?.entryGroupId || 0) > 0 ? (forwardGroupById.get(Number(tun.entryGroupId)) || tun.entryGroup) : null, egDom = String(eg?.domain || "").trim(), ems = eg && normFgMode(eg) === "entry" ? enabledHostMembers(eg) : [];
    const ids: number[] = Array.isArray(tun?.entryHostIds) && tun.entryHostIds.length ? tun.entryHostIds.map(Number).filter((id: number) => Number.isInteger(id) && id > 0) : ems.length ? ems.map((m: any) => Number(m?.hostId || 0)).filter((id: number) => id > 0) : [Number(tun?.entryHostId || getTunnelHopIds(tun)[0] || 0)].filter((id) => id > 0);
    const withV6 = () => (v6 ? appendIpv6(rows, ids.flatMap((hid) => getHostEntryAddresses(tunEntryHost(tun, hid)))) : rows);
    if (egDom) { pushUniqueAddr(rows, "入口组", egDom); return withV6(); }
    if (ids.length > 1) { for (const hid of ids) { const h = tunEntryHost(tun, hid); for (const e of getHostEntryAddresses(h)) pushUniqueAddr(rows, h?.name ? `${h.name}` : e.label, e.value); } return withV6(); }
    for (const e of getHostEntryAddresses(tunEntryHost(tun, ids[0] || Number(tun?.entryHostId || getTunnelHopIds(tun)[0] || 0)))) pushUniqueAddr(rows, e.label, e.value);
    return rows;
  };
  const memberEntryHost = (m: any) => { const hid = Number(m?.hostId || 0); if (hid > 0) return resolveEntryHost(hid, m?.host); const tid = Number(m?.tunnelId || 0); if (tid > 0) { const tun = tunnelById.get(tid); return resolveEntryHost(tun?.entryHostId, tun?.entryHost || m?.host); } return m?.host || null; };
  const pushMemberAddrs = (rows: EntryAddress[], m: any, v6 = false) => { const tid = Number(m?.tunnelId || 0); if (tid > 0) { const tr = getTunEntryAddrs(tunnelById.get(tid), v6); tr.forEach((e) => pushUniqueAddr(rows, e.label, e.value)); if (tr.length) return; } getHostEntryAddresses(memberEntryHost(m)).forEach((e) => pushUniqueAddr(rows, e.label, e.value)); pushUniqueAddr(rows, "入口", m?.entryAddress); };
  const getFgEntryAddrs = (g: any, v6 = false): EntryAddress[] => {
    if (!g) return [];
    const rows: EntryAddress[] = [];
    if (isChainGroup(g)) {
      const eg = g.entryGroupId ? (forwardGroupById.get(Number(g.entryGroupId)) || g.entryGroup) : null, dom = fgEntryDomain(g), ems = eg && normFgMode(eg) === "entry" ? enabledHostMembers(eg) : [];
      const withV6 = () => { if (!v6) return rows; const c: EntryAddress[] = []; for (const m of ems.length ? ems : (g.members || []).slice(0, 1)) pushMemberAddrs(c, m, true); return appendIpv6(rows, c); };
      if (dom) { pushUniqueAddr(rows, "入口组", dom); return withV6(); }
      if (ems.length) { const md = ems.map((m: any) => getHostEntryAddresses(memberEntryHost(m)).find((e) => addressFamily(e.value) === "hostname")).find(Boolean); md ? pushUniqueAddr(rows, md.label, md.value) : pushMemberAddrs(rows, ems[0], v6); return withV6(); }
      pushMemberAddrs(rows, (g.members || [])[0], v6); return rows;
    }
    const ems = (Array.isArray(g?.members) ? g.members : []).filter((m: any) => m?.isEnabled !== false), parallel = normFgMode(g) === "port" && (Number(g.entryGroupId || 0) > 0 || ems.length > 1), dom = String(g?.domain || (parallel ? fgEntryDomain(g) : "")).trim();
    if (dom) { pushUniqueAddr(rows, fgRouteLabel(g), dom); if (!parallel && !v6) return rows; }
    const activeId = Number(g?.activeMemberId || 0);
    for (const m of [...ems].sort((a: any, b: any) => (activeId > 0 && Number(a.id) === activeId ? -1 : activeId > 0 && Number(b.id) === activeId ? 1 : Number(a.priority || 0) - Number(b.priority || 0)))) {
      const mr: EntryAddress[] = []; pushMemberAddrs(mr, m, v6);
      if (dom && !parallel) { if (mr.length) return appendIpv6(rows, mr); } else { mr.forEach((e) => pushUniqueAddr(rows, e.label, e.value)); if (rows.length && !parallel) return rows; }
    }
    return rows;
  };
  const getRuleEntries = (r: any, v6 = false): EntryAddress[] => { const te = getTunEntryAddrs(r.tunnelId ? tunnelById.get(Number(r.tunnelId)) : null, v6); return te.length ? te : getHostEntryAddresses(getEntryHost(r)); };
  const copyEntryAddress = async (rule: any, entryValue?: string, key?: string) => {
    const g = rule.forwardGroupId ? forwardGroupById.get(Number(rule.forwardGroupId)) : null, isChain = !!g && isChainGroup(g);
    const entry = String(entryValue || (g ? getFgEntryAddrs(g)[0]?.value : getRuleEntries(rule)[0]?.value || getHostEntryAddresses(getEntryHost(rule))[0]?.value) || "").trim();
    if (!entry) return void toast.error(!rule.forwardGroupId ? t("未获取到主机入口地址") : isChain ? t("该转发链未配置可用入口地址") : t("该{0}未配置可用入口地址", [fgRouteLabel(g)]));
    const text = formatAddressWithPort(entry, rule.sourcePort);
    await copyWithFeedback(key || `entry:${rule.id}`, text, { success: t("已复制入口地址: {0}", [text]), error: t("复制未成功。请检查浏览器权限；HTTP 访问建议使用 HTTPS，也可手动复制。") });
  };
  const renderStatusDot = (r: any) => { const v = visualStatuses.get(Number(r.id))?.display || resolveVisualStatus(r); return <WithTip tip={v.title} contentClassName="max-w-72 text-xs"><span role="img" tabIndex={0} aria-label={v.title} className={cn("inline-block size-2 shrink-0 rounded-full focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/30", VISUAL_STYLE[v.state].dot)} /></WithTip>; };
  const renderTableStatus = (r: any) => { const v = isRuleSupported(r) ? (visualStatuses.get(Number(r.id))?.display || resolveVisualStatus(r)) : { state: "error" as const, title: unsupportedTitle }; const st = VISUAL_STYLE[v.state], lbl = t(v.state === "running" ? "在线" : v.state === "pending" ? "检测中" : "离线"); return <WithTip tip={v.title} contentClassName="max-w-72 text-xs"><span tabIndex={0} aria-label={`${lbl} · ${v.title}`} className={cn("mx-auto inline-flex h-6 items-center justify-center gap-2 whitespace-nowrap rounded-full border bg-clip-padding px-3 text-xs font-medium leading-none [text-box:trim-both_cap_alphabetic] focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/30", st.pill)}><span aria-hidden="true" className={cn("size-2 shrink-0 rounded-full", st.tableDot)} /><span>{lbl}</span></span></WithTip>; };
  const renderEnabledSwitch = (r: any) => {
    const supported = isRuleSupported(r), allowed = r.resourceAccessAllowed !== false, enabled = allowed && !!r.isEnabled;
    if (!isAdmin && isAdminManagedRule(r)) return <WithTip tip={t("管理员自定义规则仅可查看，请联系管理员修改")}><span className="inline-flex shrink-0"><Switch checked={supported && allowed && !!r.isEnabled && !r.ruleLimitReason} disabled className={SWITCH_HIT_CLS} aria-label={t("仅可查看")} /></span></WithTip>;
    if (supported && allowed) return <WithTip tip={t(enabled ? "关闭后该转发规则将停止下发和转发" : "开启后该转发规则将重新下发并恢复转发")}><OptimisticSwitch checked={enabled} onCheckedChangeAsync={async (c) => { const id = Number(r?.id || 0); if (!id) throw new Error(t("规则不存在")); await toggleMut.mutateAsync({ id, isEnabled: c }); }} onToggleSuccess={(c) => toast.success(t(c ? "规则已开启" : "规则已关闭"))} onToggleError={(e) => toast.error(e instanceof Error ? e.message : t("切换规则状态失败"))} className={SWITCH_HIT_CLS} aria-label={t("{0}转发规则 {1}", [t(enabled ? "停用" : "启用"), r.name || ""])} /></WithTip>;
    return <WithTip tip={allowed ? unsupportedTitle : revokedTitle}><span className="inline-flex shrink-0"><Switch checked={false} disabled className={SWITCH_HIT_CLS} aria-label={t(allowed ? "当前协议不支持，规则已停用" : "资源授权已失效，规则已停用")} /></span></WithTip>;
  };
  const getTransferDisplay = (r: any, includeIpv6 = false) => {
    const g = r.forwardGroupId ? forwardGroupById.get(Number(r.forwardGroupId)) : null, isChain = isChainGroup(g), gl = fgRouteLabel(g);
    const raw = r.forwardGroupId ? getFgEntryAddrs(g, includeIpv6) : getRuleEntries(r, includeIpv6);
    const items = raw.length ? raw : [{ label: r.forwardGroupId ? (isChain ? t("转发链") : gl) : t("入口"), value: r.forwardGroupId ? ((isChain ? fgEntryDomain(g) : g?.domain) || g?.members?.[0]?.entryAddress || "") : "" }];
    const resolved = filterDisplayEntries(items, includeIpv6).filter((e) => String(e.value || "").trim()).map((e) => ({ ...e, text: formatAddressWithPort(e.value, r.sourcePort), copyable: true }));
    const entryAddresses = resolved.length ? resolved : [{ label: t("入口"), value: "", text: t("入口地址暂不可用"), copyable: false }], entryAddress = resolved.map((e) => e.text).join(" / ");
    return { entryAddresses, targetAddress: formatAddressWithPort(r.targetIp, r.targetPort), entryTitle: r.forwardGroupId ? t("复制{0}入口: {1}", [gl, entryAddress]) : t("复制入口地址: {0}", [entryAddress]), failoverCount: parseRuleFailoverTargets(r.failoverTargets).filter((x) => x.targetIp && x.targetPort > 0).length, failoverEnabled: !!r.failoverEnabled, failoverStrategy: normFailover(r.failoverStrategy) };
  };
  const renderFailoverBadge = (en: boolean, st: FailoverStrategy, cnt: number) => (en ? <Badge variant="outline" className="h-5 shrink-0 border-border bg-secondary bg-clip-padding px-2 font-mono text-[10px] tabular-nums text-foreground">{failoverLabels[st]} +{cnt}</Badge> : null);
  const renderEntryBtn = (r: any, e: { label: string; value: string; text: string; copyable: boolean }, mode: "card" | "table", multi: boolean, entryTitle: string) => {
    const key = `${mode}:${r.id}:${e.label}:${e.value}`, copied = copiedKey === key;
    const btn = <button key={`${e.label}:${e.value}`} type="button" onClick={() => e.copyable && void copyEntryAddress(r, e.value, key)} disabled={!e.copyable} className={mode === "card" ? "pearl-button group flex min-h-8 max-w-full min-w-0 items-center gap-2 rounded-[2px] bg-card/80 px-2 py-1 text-left enabled:hover:bg-secondary disabled:cursor-default disabled:text-muted-foreground" : "pearl-button group inline-flex min-h-8 max-w-full min-w-0 items-center gap-1 rounded-[4px] border border-border bg-muted/30 bg-clip-padding px-2 py-1 text-left enabled:hover:bg-muted/70 disabled:cursor-default disabled:text-muted-foreground"}>{mode === "card" ? e.copyable && <span className="w-[4ch] shrink-0 text-[10px] leading-4 text-muted-foreground">{addressFamily(e.value) === "ipv6" ? "IPv6" : "IPv4"}</span> : multi && <span className="shrink-0 text-[11px] text-muted-foreground">{t(e.label)}</span>}<code className={mode === "card" ? "min-w-0 flex-1 text-left font-mono font-normal tabular-nums text-[11px] leading-4 break-all" : "min-w-0 truncate tabular-nums"}>{e.text}</code>{e.copyable && <IconSwitch active={copied} activeIcon={<CheckIcon className="h-3 w-3 text-[var(--ink-terminal)]" />} inactiveIcon={<CopyIcon className="h-3 w-3 text-muted-foreground opacity-60 group-hover:opacity-100" />} className="h-3 w-3 shrink-0" />}</button>;
    return <WithTip key={`${e.label}:${e.value}`} tip={e.copyable ? (copied ? t("已复制") : mode === "card" ? t("复制入口地址: {0}", [e.text]) : `${entryTitle}${multi ? ` (${t(e.label)})` : ""}`) : undefined}>{btn}</WithTip>;
  };
  const renderTransfer = (r: any) => {
    const { entryAddresses, targetAddress, entryTitle, failoverCount, failoverEnabled, failoverStrategy } = getTransferDisplay(r, true);
    const lblCls = "mb-1 flex items-center gap-1 font-mono text-[10px] uppercase tracking-[0.06em] leading-4 text-muted-foreground";
    return <div className="pearl-transfer rule-standard-transfer-sections min-w-0 font-mono text-xs tabular-nums">
      <div className="pearl-readout px-2 py-2"><div className={lblCls}>{t("入口")}</div><div className="flex min-w-0 flex-col gap-1">{entryAddresses.map((e) => renderEntryBtn(r, e, "card", entryAddresses.length > 1, entryTitle))}</div></div>
      <div className="flex justify-center"><span aria-hidden="true" className="pearl-transfer-connector inline-flex h-5 w-5 items-center justify-center rounded-full border border-border bg-card bg-clip-padding text-foreground"><ArrowLineDownIcon className="h-3 w-3 shrink-0" /></span></div>
      <div className="pearl-readout px-2 py-2"><div className={lblCls}>{t("出口")}</div><div className="flex min-w-0 items-center gap-2"><code className="min-w-0 flex-1 rounded-[2px] bg-card/80 px-2 py-1 font-mono font-normal tabular-nums text-[11px] leading-4 break-all" title={targetAddress}>{targetAddress}</code>{renderFailoverBadge(failoverEnabled, failoverStrategy, failoverCount)}</div></div>
    </div>;
  };
  const ruleKernelWarn = (r: any) => buildKernelWarning(r, getEntryHost(r), r.forwardGroupId ? forwardGroupById.get(Number(r.forwardGroupId)) : null, hostById, forwardGroupById);
  const renderWarnBadge = (w: string | null) => (w ? <WithTip tip={w} contentClassName="max-w-72 text-pretty"><Badge tabIndex={0} variant="outline" className="h-5 w-fit border-border bg-secondary px-2 text-[10px] text-foreground"><WarningCircleIcon className="h-3 w-3" />{t("跨 IPv4/IPv6 风险")}</Badge></WithTip> : null);
  const renderRouteBadge = (r: any, compactRow = false, badgesOnly = false) => {
    const tun = isTunRule(r) ? tunnelById.get(Number(r.tunnelId)) : null, g = r.forwardGroupId ? forwardGroupById.get(Number(r.forwardGroupId)) : null;
    const warn = renderWarnBadge(ruleKernelWarn(r)), label = r.forwardGroupId ? fgRouteLabel(g) : tun ? getTunDisp(tun).badgeLabel : ftLabel(r.forwardType);
    const RouteIcon = r.forwardGroupId ? (normFgMode(g) === "port" ? ArrowsLeftRightIcon : StackIcon) : tun ? GraphIcon : toolIcon(r.forwardType);
    const badge = <Badge variant="outline" className={`h-5 min-w-0 w-fit whitespace-nowrap px-2 text-[10px] ${r.forwardGroupId ? "border-border bg-secondary/50 text-foreground" : "border-border text-foreground"}`}><RouteIcon className="h-3 w-3 shrink-0" /><span className="truncate">{label}</span></Badge>;
    const toolFt = g ? fgForwardType(g, r.forwardType) : normalizeRuleForwardType(r.forwardType), TIcon = toolIcon(toolFt);
    const toolBadge = !!r.forwardGroupId && <Badge variant="outline" className="h-5 min-w-0 w-fit whitespace-nowrap border-border bg-secondary/60 px-2 text-[10px] text-foreground [&>svg]:shrink-0"><TIcon className="h-3 w-3" /><span className="truncate">{ftLabel(toolFt)}</span></Badge>;
    if (badgesOnly) return <>{badge}{toolBadge}</>;
    if (r.forwardGroupId || !tun) return !r.forwardGroupId && !warn ? badge : <div className={`flex min-w-0 items-center gap-1 ${compactRow ? "justify-center overflow-hidden" : "flex-wrap"}`}>{badge}{toolBadge}{warn}</div>;
    return compactRow ? <div className="flex min-w-0 items-center justify-center gap-2 overflow-hidden">{badge}<div className="min-w-0 text-muted-foreground">{renderTunRoute(tun, false)}</div>{warn}</div> : <div className="flex min-w-0 flex-col gap-1">{badge}<div className="min-w-0 text-muted-foreground">{renderTunRoute(tun, true)}</div></div>;
  };
  const renderDailyVal = (r: any, dir: "in" | "out") => { const tr = dailyTrafficByRule.get(r.id), v = Number(dir === "in" ? tr?.bytesIn : tr?.bytesOut) || 0; if (!tr || v <= 0) return <span className="font-mono text-xs tabular-nums text-muted-foreground">—</span>; const Icon = dir === "in" ? ArrowLineDownIcon : ArrowLineUpIcon; return <span className={`inline-flex items-center justify-center gap-1 whitespace-nowrap font-mono text-xs tabular-nums ${dir === "in" ? "text-[var(--ink-terminal)]" : "text-foreground"}`}><Icon className="h-3 w-3 shrink-0" /> {formatBytes(v)}</span>; };
  const renderTotalTraffic = (r: any, table = false) => {
    const tr = totalTrafficByRule.get(r.id), tot = Number(tr?.bytesIn || 0) + Number(tr?.bytesOut || 0);
    if (!tr || (!table && tot <= 0)) return <span className="text-xs tabular-nums text-muted-foreground">{table ? t("累计 —") : "—"}</span>;
    const node = <WithTip tip={t("累计入向 {0} / 出向 {1}", [formatBytes(Number(tr.bytesIn || 0)), formatBytes(Number(tr.bytesOut || 0))])} contentClassName="tabular-nums"><span tabIndex={0} className={cn("inline-flex items-center gap-1 whitespace-nowrap text-xs font-medium tabular-nums text-foreground", table && "justify-center")}><ArrowsLeftRightIcon className="h-3 w-3 shrink-0 text-muted-foreground" />{table ? t("累计 ") : ""}{formatBytes(tot)}</span></WithTip>;
    return table ? <div className="flex min-w-0 items-center justify-center whitespace-nowrap text-xs">{node}</div> : node;
  };
  const renderLatency = (r: any) => { const p = stableProbeByRule.get(Number(r.id)); return !p?.latestLatencyAt ? <span className="whitespace-nowrap text-xs text-muted-foreground">{t("未测试")}</span> : p.latestLatencyIsTimeout ? <LatencyRating isTimeout timeoutText={t("超时")} className="whitespace-nowrap" /> : typeof p.latestLatencyMs === "number" && Number.isFinite(p.latestLatencyMs) ? <LatencyRating latencyMs={p.latestLatencyMs} className="whitespace-nowrap" /> : <span className="whitespace-nowrap text-xs text-muted-foreground">{t("未测试")}</span>; };
  const renderActions = (r: any, centered = false) => {
    const jc = centered ? "justify-center" : "justify-end", supported = isRuleSupported(r), openDetail = () => setTrafficDetailRule({ id: r.id, name: r.name, isForwardChain: getRuleCat(r, forwardGroupById) === "chain" });
    if (!isAdmin && isAdminManagedRule(r)) return <div data-hit-gap-row="sm" className={cn("flex items-center gap-1", jc)}><span className="text-[11px] text-muted-foreground">{t("仅可查看")}</span><TipIconButton label={t("查看链路延迟历史")} icon={<PulseIcon className="h-3.5 w-3.5 shrink-0" />} onClick={openDetail} />{supported && <TipIconButton label={t("检测链路延迟")} icon={<StethoscopeIcon className="h-3.5 w-3.5 shrink-0" />} onClick={() => setSelfTestRule({ id: r.id, name: r.name })} />}</div>;
    if (!supported) return <div data-hit-gap-row="sm" className={cn("flex items-center gap-1 whitespace-nowrap", jc)}><TipIconButton label={t("编辑并切换到可用转发资源")} icon={<PencilSimpleIcon className="h-3.5 w-3.5 shrink-0" />} onClick={() => openEdit(r)} /><TipIconButton label={t("删除规则")} icon={<TrashIcon className="h-3.5 w-3.5 shrink-0" />} className="h-8 w-8 text-destructive hover:text-destructive" onClick={() => void handleDeleteOne(r)} /></div>;
    const resetting = resetTrafficMut.isPending && resettingKey === Number(r.id);
    return <div data-hit-gap-row="sm" className={cn("flex items-center gap-1 whitespace-nowrap", jc)}><TipIconButton label={t("查看链路延迟历史")} icon={<PulseIcon className="h-3.5 w-3.5 shrink-0" />} onClick={openDetail} /><TipIconButton label={t("检测链路延迟")} icon={<StethoscopeIcon className="h-3.5 w-3.5 shrink-0" />} onClick={() => setSelfTestRule({ id: r.id, name: r.name })} /><TipIconButton label={t(resetTrafficMut.isPending ? "正在重置统计数据" : "重置规则数据")} icon={<IconSwitch active={resetting} activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-3.5 w-3.5 shrink-0" />} inactiveIcon={<ArrowCounterClockwiseIcon className="h-3.5 w-3.5 shrink-0" />} className="h-3.5 w-3.5" />} disabled={resetTrafficMut.isPending} wrapDisabled onClick={() => void confirmResetTraffic({ scope: "rule", rule: r })} /><TipIconButton label={t("编辑规则")} icon={<PencilSimpleIcon className="h-3.5 w-3.5 shrink-0" />} onClick={() => openEdit(r)} /><TipIconButton label={t("删除规则")} icon={<TrashIcon className="h-3.5 w-3.5 shrink-0" />} className="h-8 w-8 text-destructive hover:text-destructive" onClick={() => void handleDeleteOne(r)} /></div>;
  };
  const handleFilterResourceChange = (value: string) => { const next = normalizeRuleResourceFilter(value), p = parseRuleResourceFilter(next); setFilterResource(next); storeString(filterResKey, next); if (p.type) { setResMenuType(p.type); setRuleCategory(p.type); } else setRuleCategory("all"); setResMenuOpen(false); };
  const handleRuleCategoryChange = (v: string) => { const next = (v === "local" || v === "tunnel" ? v : "all") as RuleCategory; setRuleCategory(next); const sel = parseRuleResourceFilter(filterResource); if (next === "all" && sel.type) { setFilterResource("all"); storeString(filterResKey, "all"); } else if (next !== "all" && sel.type !== next) { setFilterResource(next); storeString(filterResKey, next); setResMenuType(next); } };
  const renderGroupHeader = (g: { type: RuleGroupType; label: string; rules: any[] }, compact = false) => { const c = !!collapsed[g.type]; return <button type="button" aria-expanded={!c} onClick={() => setCollapsed((p) => { const n = { ...p, [g.type]: !p[g.type] }; storeRuleGroupCollapsed(n); return n; })} className={cn("pearl-button flex min-h-9 w-full min-w-0 items-center gap-2 px-2 py-2 text-left hover:bg-muted/45 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring/30", compact ? "rounded-[4px]" : "rounded-[8px]")}><CaretRightIcon className={`h-4 w-4 shrink-0 text-muted-foreground transition-transform duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none ${c ? "" : "rotate-90"}`} />{groupIcon(g.type, compact ? "h-3.5 w-3.5" : "h-4 w-4")}<span className="truncate text-sm font-medium">{g.label}</span><Badge variant="secondary" className="h-5 shrink-0 px-2 font-mono text-[11px] tabular-nums">{g.rules.length}</Badge></button>; };
  const isCheckDisabled = (sel: boolean, isSel: boolean) => !sel || inlineBusy || selectingAll || copyWorking || (!isSel && selectedRuleIds.length >= MAX_BATCH_SEL);
  const renderTableCell = (r: any, col: RuleTableColumnId) => {
    switch (col) {
      case "status": return <div className="flex justify-center">{renderTableStatus(r)}</div>;
      case "name": { const w = [!isRuleSupported(r) && `${protoUnsupported(getRuleProtoKey(r))}${t(" 当前不支持")}`, r.protocolBlockReason || (r.resourceAccessAllowed === false && revokedTitle)].filter(Boolean).join(" · "); return <><span className="block truncate font-medium" title={r.name}>{r.name}</span>{w && <span className="mt-1 block truncate text-[11px] leading-4 text-destructive" title={w}>{w}</span>}</>; }
      case "owner": return <span className="block truncate text-sm text-muted-foreground" title={ruleOwnerName(r)}>{ruleOwnerName(r)}</span>;
      case "resource": return <span className="block truncate text-sm text-muted-foreground" title={ruleResName(r)}>{ruleResName(r)}</span>;
      case "entry": { const d = getTransferDisplay(r); return <div data-hit-gap-row="sm" className="flex min-w-0 flex-wrap items-center justify-center gap-1 font-mono text-[11px] tabular-nums leading-5">{d.entryAddresses.map((e) => renderEntryBtn(r, e, "table", d.entryAddresses.length > 1, d.entryTitle))}</div>; }
      case "exit": { const d = getTransferDisplay(r); return <div className="flex min-w-0 items-center justify-center gap-2 font-mono text-[11px] tabular-nums leading-5"><code className="min-w-0 truncate rounded-[4px] border border-border bg-muted/30 bg-clip-padding px-2 py-1 tabular-nums" title={d.targetAddress}>{d.targetAddress}</code>{renderFailoverBadge(d.failoverEnabled, d.failoverStrategy, d.failoverCount)}</div>; }
      case "route": return renderRouteBadge(r, true);
      case "protocol": return <Badge variant="secondary" className="max-w-full truncate whitespace-nowrap text-[11px]">{formatForwardRuleProtocol(r.protocol)}</Badge>;
      case "total": return renderTotalTraffic(r, true);
      case "quota": return isAdminManagedRule(r) ? <RuleUsageSummary rule={r} totals={totalTrafficByRule.get(r.id)} compact /> : <span className="text-muted-foreground">—</span>;
      case "daily": return <div className="mx-auto inline-flex min-w-0 flex-col items-center gap-1 whitespace-nowrap text-xs leading-4">{renderDailyVal(r, "in")}{renderDailyVal(r, "out")}</div>;
      case "latency": return <div className="flex min-w-0 items-center justify-center whitespace-nowrap text-xs">{renderLatency(r)}</div>;
      case "enabled": return <div className="flex justify-center">{renderEnabledSwitch(r)}</div>;
      case "actions": return renderActions(r, true);
    }
  };
  const renderTableRow = (r: any, s?: RuleSortableState) => {
    const supported = isRuleSupported(r), id = Number(r.id), isSel = selRuleIdSet.has(id);
    return <TableRow key={r.id} data-state={isSel ? "selected" : undefined} {...(s?.itemProps || {})} className={cn("group/sortable h-16", !supported && "opacity-70", s?.isDragging && "opacity-55", s?.isDropTarget && "bg-primary/5")}>
      <TableCell className="w-[44px] px-2 py-2">{s && <SortableDragHandle dragHandleProps={s.handleProps} visible={s.isDragging} busy={reorderMut.isPending} className="mx-auto" />}</TableCell>
      <TableCell className="w-[36px] px-2 py-2 text-center [&:has([role=checkbox])]:pr-2"><div className="flex items-center justify-center" onClick={(e) => e.stopPropagation()}><Checkbox aria-label={r.name} className="after:-inset-2 [@media(pointer:coarse)]:after:-inset-4" checked={isSel} disabled={isCheckDisabled(canSelRule(r), isSel)} onCheckedChange={(c) => toggleSelIds([id], Boolean(c))} /></div></TableCell>
      {effectiveCols.map((col) => <TableCell key={col.id} className="overflow-hidden px-3 py-2 text-center">{renderTableCell(r, col.id)}</TableCell>)}
    </TableRow>;
  };
  const renderRuleCard = (r: any, s?: RuleSortableState) => {
    const supported = isRuleSupported(r), id = Number(r.id), isSel = selRuleIdSet.has(id), blockMsg = r.protocolBlockReason || (r.resourceAccessAllowed === false ? revokedTitle : "");
    const tun = !r.forwardGroupId && isTunRule(r) ? tunnelById.get(Number(r.tunnelId)) : null;
    const cls = cn("group/sortable relative action-card rule-standard-card", !supported && "opacity-70", isSel && "[box-shadow:0_0_0_1px_color-mix(in_srgb,var(--foreground)_30%,transparent),var(--geist-shadow-subtle)]", s?.isDragging && "opacity-55 [box-shadow:0_0_0_1px_color-mix(in_srgb,var(--foreground)_35%,transparent),var(--geist-shadow-elevated)]", s?.isDropTarget && "[box-shadow:0_0_0_1px_color-mix(in_srgb,var(--foreground)_45%,transparent),var(--geist-shadow-elevated)]");
    return <Card key={r.id} disableEnterAnimation={Boolean(s?.isDragging)} interactive={supported && !s?.isDragging} {...(s?.itemProps || {})} className={cls}>
      <CardContent className="action-card-content rule-standard-card-content p-4">
        <div className="flex min-w-0 items-start justify-between gap-3">
          <div className="flex min-w-0 flex-1 items-start gap-2">
            <div className="mt-1 flex shrink-0 items-center" onClick={(e) => e.stopPropagation()}><Checkbox aria-label={r.name} className="after:-inset-2 [@media(pointer:coarse)]:after:-inset-4" checked={isSel} disabled={isCheckDisabled(canSelRule(r), isSel)} onCheckedChange={(c) => toggleSelIds([id], Boolean(c))} /></div>
            <div className="mt-1 flex h-5 w-4 shrink-0 items-center justify-center">{supported ? renderStatusDot(r) : <span className="size-2 rounded-full bg-destructive/60" />}</div>
            <div className="min-w-0"><div className="truncate font-medium">{r.name}</div>{isAdmin && <div className="mt-1 text-xs text-muted-foreground">{t("用户: ")}{ruleOwnerName(r)}</div>}<div className="mt-1 text-xs text-muted-foreground">{ruleResName(r)}</div>{!supported && <div className="mt-1 text-[11px] text-destructive">{protoUnsupported(getRuleProtoKey(r))}{t(" 当前不支持")}</div>}{blockMsg && <div className="mt-1 text-[11px] leading-4 text-pretty text-destructive">{blockMsg}</div>}</div>
          </div>
          <div data-rule-card-controls="" data-hit-gap-row="sm" className="flex h-8 shrink-0 items-center gap-1"><span data-rule-card-drag-slot="" className="flex size-8 shrink-0 items-center justify-center">{s && <SortableDragHandle dragHandleProps={s.handleProps} visible={s.isDragging} busy={reorderMut.isPending} className="bg-card/70" />}</span>{renderEnabledSwitch(r)}</div>
        </div>
        <div className="rule-standard-card-transfer min-w-0">{renderTransfer(r)}</div>
        <div data-rule-card-meta className="min-w-0 space-y-1 text-xs">
          <div data-rule-card-tags className="flex h-5 min-w-0 flex-nowrap items-center gap-2"><div className="flex min-w-0 shrink items-center gap-1 overflow-hidden">{renderRouteBadge(r, false, true)}</div><Badge variant="secondary" className="h-5 shrink-0 whitespace-nowrap px-2 text-[11px]">{formatForwardRuleProtocol(r.protocol)}</Badge></div>
          {tun && <div data-rule-card-path className="h-4 min-w-0 overflow-hidden text-muted-foreground">{renderTunRoute(tun, false)}</div>}
          {renderWarnBadge(ruleKernelWarn(r))}{!supported && <Badge variant="outline" className="h-5 border-destructive/30 px-2 text-[11px] text-destructive">{protoUnsupported(getRuleProtoKey(r))}{t(" 不支持")}</Badge>}
        </div>
        <div className="grid grid-cols-2 gap-x-3 gap-y-2 border-t border-border pt-3 text-xs tabular-nums"><div className="min-w-0"><div className="mb-1 text-muted-foreground">{t("24H 入向")}</div>{renderDailyVal(r, "in")}</div><div className="min-w-0"><div className="mb-1 text-muted-foreground">{t("24H 出向")}</div>{renderDailyVal(r, "out")}</div><div className="min-w-0"><div className="mb-1 flex h-4 items-center gap-1 text-muted-foreground">{t("累计流量")}<RuleUsageSummary rule={r} totals={totalTrafficByRule.get(r.id)} iconOnly /></div>{renderTotalTraffic(r)}</div><div className="min-w-0"><div className="mb-1 text-muted-foreground">{t("链路延迟")}</div>{renderLatency(r)}</div></div>
        <div className="action-card-footer flex justify-end pt-1">{renderActions(r)}</div>
      </CardContent>
    </Card>;
  };
  const renderCardCollection = (mobile: boolean) => {
    const gridCls = mobile ? "grid gap-3" : "standard-card-grid gap-4";
    return <div className={mobile ? "sm:hidden" : undefined}>
      {groupCards ? <div className={mobile ? "space-y-4" : "space-y-5"}>{ruleGroups.map((g) => <section key={g.type} className="space-y-2">{renderGroupHeader(g)}<div className="pearl-collapse -m-1" data-open={!collapsed[g.type] ? "true" : "false"} aria-hidden={!!collapsed[g.type] || undefined}><div inert={!!collapsed[g.type] ? true : undefined}><div className={cn("p-1", gridCls)}>{g.rules.map((r: any) => renderRuleCard(r))}</div></div></div></section>)}</div>
        : <SortableReorderContext sortable={ruleSortable} ids={pagedRules.map((r: any) => Number(r.id))} strategy={mobile ? "vertical" : "rect"} restrictToList={mobile}><div className={gridCls}>{pagedRules.map((r: any) => <SortableItem key={r.id} id={Number(r.id)} disabled={ruleSortable.disabled}>{(s) => renderRuleCard(r, sortingOn ? s : undefined)}</SortableItem>)}</div></SortableReorderContext>}
    </div>;
  };
  const renderChips = (ms: any[], cls: string) => <>{ms.slice(0, 4).map((m: any, i: number) => <span key={m.id} className={cn("tabular-nums", cls)}>{i + 1}. {fgMemberLabel(m)}</span>)}{ms.length > 4 && <span className="tabular-nums">+{ms.length - 4}</span>}</>;
  const renderConflictSelect = (disabled: boolean) => <div className="space-y-2"><Label>{t("端口冲突处理")}</Label><Select value={copyConflict} onValueChange={(v) => setCopyConflict(v as any)} disabled={disabled}><SelectTrigger className="h-9 text-xs"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="skip">{t("跳过冲突规则")}</SelectItem><SelectItem value="auto">{t("自动分配新端口")}</SelectItem><SelectItem value="error">{t("遇到冲突时报错")}</SelectItem></SelectContent></Select></div>;
  const renderScopeFields = (o: { scope: RuleTransferScopeType; onScopeChange: (n: RuleTransferScopeType) => void; resourceId: string; onResourceChange: (id: string) => void; resources: any[]; disabled?: boolean; showCounts?: boolean }) => <div className="grid gap-3 sm:grid-cols-[minmax(0,10rem)_minmax(0,1fr)]"><div className="space-y-2"><Label>{t("类型")}</Label><Select value={o.scope} disabled={o.disabled} onValueChange={(v) => o.onScopeChange(v as RuleTransferScopeType)}><SelectTrigger><SelectValue /></SelectTrigger><SelectContent>{scopeOpts.map((opt) => <SelectItem key={opt.value} value={opt.value}>{opt.label}</SelectItem>)}</SelectContent></Select></div><div className="space-y-2"><Label>{scopeLabels[o.scope]}</Label><Select value={o.resourceId || undefined} disabled={o.disabled || !o.resources.length} onValueChange={o.onResourceChange}><SelectTrigger><SelectValue placeholder={t("请选择{0}", [scopeLabels[o.scope]])} /></SelectTrigger><SelectContent>{o.resources.map((r: any) => { const lbl = transferResLabel(o.scope, r); return <SelectItem key={r.id} value={String(r.id)} textValue={lbl} className="tabular-nums">{o.showCounts ? `${lbl} (${getRulesForScope(o.scope, String(r.id)).length})` : lbl}</SelectItem>; })}</SelectContent></Select></div></div>;
  const renderSummaryCard = (title: string, field: "bytesIn" | "bytesOut" | "connections", icon: ReactNode, dailyCls = "text-foreground") => {
    const fmt = (v: number) => (field === "connections" ? v.toLocaleString(getFormatLocale()) : formatBytes(v)), fb = field === "connections" ? "0" : "0 B";
    return <Card key={field} hoverable disableEnterAnimation><CardContent className="relative flex min-w-0 items-center justify-between p-3 sm:gap-3 sm:p-4"><div className="w-full min-w-0 sm:flex-1"><p className="rule-traffic-title geist-eyebrow">{title}</p><div className="mt-2 grid min-w-0 gap-1 sm:flex sm:flex-wrap sm:items-baseline sm:gap-x-3 sm:gap-y-1"><div className="rule-traffic-total flex min-w-0 flex-wrap items-baseline gap-x-1 gap-y-1"><span className="shrink-0 whitespace-nowrap font-mono text-[10px] uppercase tracking-[0.06em] text-muted-foreground"><span className="sm:hidden">{t("总")}</span><span className="hidden sm:inline">{t("累计")}</span></span><AnimatedStatValue as="span" value={fmt(totalTotals[field])} loading={totalsLoading} cacheKey={`rules.traffic.${trafficCacheScope}.total.${field}`} fallbackCacheKeys={[`rules.traffic.${trafficLastScope}.total.last.${field}`, `rules.traffic.total.last.${field}`]} mirrorCacheKeys={[`rules.traffic.${trafficLastScope}.total.last.${field}`, `rules.traffic.total.last.${field}`]} fallbackValue={fb} className="min-w-0 break-words font-heading text-base font-[450] tracking-[-0.03em] tabular-nums [overflow-wrap:anywhere] sm:text-xl" /></div><div className="flex min-w-0 flex-wrap items-baseline gap-x-1 gap-y-1"><span className="shrink-0 whitespace-nowrap font-mono text-[10px] uppercase tracking-[0.06em] text-muted-foreground">24H</span><AnimatedStatValue as="span" value={fmt(dailyTotals[field])} loading={totalsLoading} cacheKey={`rules.traffic.${trafficCacheScope}.daily.${field}`} fallbackCacheKeys={[`rules.traffic.${trafficLastScope}.daily.last.${field}`, `rules.traffic.daily.last.${field}`]} mirrorCacheKeys={[`rules.traffic.${trafficLastScope}.daily.last.${field}`, `rules.traffic.daily.last.${field}`]} fallbackValue={fb} className={cn("min-w-0 break-words font-mono text-xs tabular-nums [overflow-wrap:anywhere]", dailyCls)} /></div></div></div>{icon}</CardContent></Card>;
  };
  const batchRulePanel = (
    <div className="space-y-3">
      <div className="flex flex-wrap items-start justify-between gap-2"><div className="min-w-0 flex-1 basis-40 space-y-1"><Label>{t("规则筛选")}</Label></div><div className="inline-flex shrink-0 items-center gap-2 self-start whitespace-nowrap rounded-full border border-border bg-secondary bg-clip-padding px-3 py-1 font-mono text-[11px] tabular-nums text-foreground [text-box:trim-both_cap_alphabetic]"><span>{t("已选规则")}</span><span className="inline-flex h-5 items-center rounded-full bg-card px-2 tabular-nums">{copySelectedRules.length}</span><span className="text-muted-foreground tabular-nums">/ {copyableRules.length}</span></div></div>
      <div className="grid gap-2">
        <Select value={copyHostId} disabled={copyWorking} onValueChange={(v) => { setCopyHostId(v); setCopyRuleIds([]); }}><SelectTrigger className="h-9 min-w-0 text-xs" aria-label={t("入口主机")}><SelectValue /></SelectTrigger><SelectContent className="w-[var(--anchor-width)] max-w-[calc(100vw-2rem)]"><SelectItem value="all">{t("所有主机")}</SelectItem>{copyHostOpts.map((h) => <SelectItem key={h.id} value={String(h.id)} className="[&>span:last-child]:min-w-0 [&>span:last-child]:flex-1"><span className="block truncate tabular-nums" title={ruleBatchHostLabel(h)}>{ruleBatchHostLabel(h)}</span></SelectItem>)}</SelectContent></Select>
        <Select value={copyCat} onValueChange={(v) => { setCopyCat(v as RuleCategory); setCopyRuleIds([]); }} disabled={copyWorking}><SelectTrigger className="h-9 text-xs"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="all">{t("全部规则")}</SelectItem><SelectItem value="tunnel">{t("隧道转发")}</SelectItem><SelectItem value="local">{t("端口转发")}</SelectItem></SelectContent></Select>
        <SearchInput value={copySearch} onChange={setCopySearch} disabled={copyWorking} placeholder={t("查找规则名称、端口或目标地址")} clearLabel={t("清空查找")} />
      </div>
      <div data-hit-gap-row="md" className="flex flex-wrap items-center gap-2"><Button type="button" variant="outline" size="sm" className="h-8 px-2 text-xs" disabled={!copyableRules.length || copyWorking} onClick={() => { const vis = copyableRules.map((r: any) => Number(r.id)); setCopyRuleIds((p) => updateSelIds(p, allCopyRulesSel ? { type: "deselect", ids: vis } : { type: "selectAll", ids: vis })); }}>{t(allCopyRulesSel ? "取消" : "全选")}</Button><span className="text-xs text-muted-foreground tabular-nums">{copyableRules.length}{t(" 项")}</span></div>
      <div className="space-y-1 rounded-[8px] border border-border bg-clip-padding p-1">{copyableRules.length ? copyableRules.map((r: any) => { const cat = getRuleCat(r, forwardGroupById), checked = copyIdSet.has(Number(r.id)); return <label key={r.id} className={CHECK_ROW_CLS(checked)}><Checkbox aria-label={r.name} className="mt-1" checked={checked} disabled={copyWorking} onCheckedChange={(c) => setCopyRuleIds((p) => updateSelIds(p, c ? { type: "selectAll", ids: [Number(r.id)] } : { type: "deselect", ids: [Number(r.id)] }))} /><span className="min-w-0 flex-1"><span className="flex min-w-0 flex-wrap items-center gap-2">{groupIcon(cat, "h-3.5 w-3.5")}<span className="min-w-0 truncate text-sm font-medium">{r.name}</span><Badge variant="secondary" className="h-5 shrink-0 px-2 text-[11px]">{desktopRuleTypeLabels[cat]}</Badge></span><RuleBatchHostSummary hosts={copyEntryHosts.get(Number(r.id)) || []} /><span className="mt-1 block truncate font-mono text-xs tabular-nums text-muted-foreground">:{r.sourcePort} -&gt; {r.targetIp}:{r.targetPort} / {ftLabel(r.forwardType)} / {formatForwardRuleProtocol(r.protocol)}</span></span></label>; }) : <div className="py-10 text-center text-sm text-muted-foreground">{t("没有匹配的转发规则")}</div>}</div>
    </div>
  );
  const curFilterResLabel = (() => { const s = parseRuleResourceFilter(filterResource); if (!s.type) return t("所有链路"); if (!s.id) return t("全部{0}", [scopeLabels[s.type]]); const r = s.type === "tunnel" ? tunnelById.get(s.id) : forwardGroupById.get(s.id); return r?.name || `${scopeLabels[s.type]} #${s.id}`; })();
  const formGroups = availGroupsFor(form.routeMode), noAddTip = !canAdd ? t("需要管理员授权后才能添加规则") : !canCreateRule ? t("暂无可用转发资源") : undefined;
  const withTip = (node: ReactNode, tip?: string, key?: string, fullMob = false) => <WithTip key={key} tip={tip} wrapperClassName={cn("inline-flex", fullMob && "w-full sm:w-auto")}>{node}</WithTip>;
  return (
    <div className="space-y-6">
      <PageHeader title={t("转发规则")} meta={<div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground"><span className="inline-flex items-center gap-2"><span aria-hidden="true" className="size-2 rounded-full bg-[#297a3a] dark:bg-[#3dd68c]" /><AnimatedStatValue value={t("{0} / {1} 已启用", [activeCount, filteredTotal])} loading={headerLoading} cacheKey={`rules.header.active.${trafficCacheScope}`} fallbackValue={t("0 / 0 已启用")} /></span></div>} actions={
        <div data-hit-gap-row="md" className="responsive-actions pearl-toolbar grid min-w-0 w-full grid-cols-2 gap-2 sm:flex sm:w-auto sm:flex-wrap sm:items-center sm:justify-end">
          <HostViewSelect className="hidden md:inline-flex" value={effectiveViewMode} onChange={(m) => { setViewMode(m); storeRuleViewMode(m); }} />
          <SpinButton variant="outline" size="sm" pending={resetTrafficMut.isPending && resettingKey === "all"} icon={<ArrowCounterClockwiseIcon className="h-3.5 w-3.5 shrink-0" />} iconClassName="h-3.5 w-3.5" disabled={ruleScopeTotal === 0 || resetTrafficMut.isPending} onClick={() => void confirmResetTraffic({ scope: "all" })}>{t("重置数据")}</SpinButton>
          {withTip(<Button variant="outline" size="sm" onClick={openImportDialog} className="w-full gap-2 sm:w-auto" disabled={!canAdd || !canCreateRule}><UploadSimpleIcon className="h-3.5 w-3.5 shrink-0" />{t("导入")}</Button>, noAddTip, undefined, true)}
          {withTip(<Button variant="outline" size="sm" onClick={openExportDialog} className="w-full gap-2 sm:w-auto" disabled={!hasAnyRules}><DownloadSimpleIcon className="h-3.5 w-3.5 shrink-0" />{t("导出")}</Button>, !hasAnyRules ? t("暂无可导出的转发规则") : undefined, undefined, true)}
          {withTip(<Button variant="outline" size="sm" onClick={openCopyDialog} className="w-full gap-2 sm:w-auto" disabled={!hasAnyRules}><ClipboardTextIcon className="h-3.5 w-3.5 shrink-0" />{t("批量管理")}</Button>, !hasAnyRules ? t("暂无可批量管理的规则") : undefined, undefined, true)}
          {withTip(<Button size="sm" onClick={() => openCreate()} className="w-full gap-2 sm:w-auto" disabled={!canAdd || !canCreateRule}><PlusIcon className="h-4 w-4 shrink-0" />{t("添加规则")}</Button>, noAddTip, undefined, true)}
        </div>
      } />
      {!canAdd && <WarningBanner text={t("当前账号没有添加转发规则的权限")} className="p-3 text-sm font-[450]" />}
      <div className="rule-traffic-summary stagger-children grid grid-cols-3 gap-2 sm:gap-4">
        {renderSummaryCard(t("入向流量"), "bytesIn", <ArrowLineDownIcon className="hidden h-4 w-4 shrink-0 text-[var(--ink-terminal)] sm:block" />, "text-[var(--ink-terminal)]")}
        {renderSummaryCard(t("出向流量"), "bytesOut", <ArrowLineUpIcon className="hidden h-4 w-4 shrink-0 text-muted-foreground sm:block" />)}
        {renderSummaryCard(t("连接次数"), "connections", <PulseIcon className="hidden h-4 w-4 shrink-0 text-muted-foreground sm:block" />)}
      </div>
      {(isAdmin || ruleScopeTotal > 0 || hasFilter || (rules && rules.length > 0)) && (
        <div className="space-y-3">
          <div className="grid gap-2 sm:flex sm:flex-wrap sm:items-center sm:gap-3">
            <div className="hidden items-center gap-2 sm:flex"><FunnelIcon className="h-4 w-4 text-muted-foreground" /><span className="text-sm text-muted-foreground">{t("筛选：")}</span></div>
            <div className="flex items-center gap-2 sm:contents">
              <SearchInput value={ruleSearch} onChange={setRuleSearch} placeholder={t("搜索端口、IP、域名或备注")} clearLabel={t("清空搜索")} wrapperClassName="relative min-w-0 flex-1 sm:w-[260px] sm:flex-none lg:w-[320px]" inputClassName="h-9 w-full pl-9 pr-9 text-sm" iconClassName="left-3 h-4 w-4" clearBtnClassName="right-1" />
              <MobileFilterToggle open={mobileFiltersOpen} onOpenChange={setMobileFiltersOpen} activeCount={Number(filterResource !== "all") + Number(isAdmin && filterUser !== "self")} />
            </div>
            <div className={mobileFilterPanelClass(mobileFiltersOpen)}>
              {isAdmin && <UserSelect value={filterUser} onValueChange={(v) => { setCopyRuleIds([]); setSelectedRuleIds([]); setShowCopyDialog(false); setShowDialog(false); resetForm(); setFilterUser(v); }} excludeUserId={user?.id} className="h-9 w-full text-xs sm:w-[180px]" specialOptions={[{ value: "self", label: t("我的规则") }, { value: "all", label: t("所有用户") }]} />}
              <DropdownMenu open={resMenuOpen} onOpenChange={setResMenuOpen} modal={false}>
                <DropdownMenuTrigger asChild><Button type="button" variant="outline" className="h-9 w-full justify-between px-3 text-xs font-normal sm:w-[192px]">{curFilterResLabel}<CaretRightIcon className="h-3.5 w-3.5 rotate-90 text-muted-foreground" /></Button></DropdownMenuTrigger>
                <DropdownMenuContent align="start" className="w-[min(34rem,calc(100vw-2rem))] p-1"><div className="grid min-h-[13rem] grid-cols-[8.5rem_minmax(0,1fr)]">
                  <div data-hit-gap-col="sm" className="flex flex-col gap-1 border-r border-border pr-1">
                    <button type="button" onClick={() => handleFilterResourceChange("all")} className={`action-menu-item pearl-button flex h-8 w-full items-center gap-2 rounded-[4px] px-2 text-left text-xs ${filterResource === "all" ? "bg-accent text-accent-foreground" : "hover:bg-muted"}`}><GridFourIcon className="h-3.5 w-3.5 shrink-0" />{t("全部")}</button>
                    {scopeOpts.map((o) => { const Icon = o.value === "local" ? ArrowsLeftRightIcon : GraphIcon; return <button key={o.value} type="button" onMouseEnter={() => setResMenuType(o.value)} onFocus={() => setResMenuType(o.value)} onClick={() => setResMenuType(o.value)} className={`action-menu-item pearl-button flex h-8 w-full items-center gap-2 rounded-[4px] px-2 text-left text-xs ${resMenuType === o.value ? "bg-accent text-accent-foreground" : "hover:bg-muted"}`}><Icon className="h-3.5 w-3.5 shrink-0" />{o.label}<CaretRightIcon className="ml-auto h-3.5 w-3.5 shrink-0 text-muted-foreground" /></button>; })}
                  </div>
                  <div className="min-w-0 pl-1">
                    <button type="button" onClick={() => handleFilterResourceChange(resMenuType)} className={`action-menu-item pearl-button flex h-8 w-full items-center rounded-[4px] px-2 text-left text-xs font-medium ${filterResource === resMenuType ? "bg-accent text-accent-foreground" : "hover:bg-muted"}`}>{t("全部")}{scopeLabels[resMenuType]}</button>
                    <div data-hit-gap-col="sm" className="mt-1 flex max-h-64 flex-col gap-1 overflow-y-auto">
                      {getTransferRes(resMenuType).length ? getTransferRes(resMenuType).map((r: any) => { const val = `${resMenuType}:${Number(r.id)}` as RuleResourceFilter, detail = resMenuType === "tunnel" ? getTunnelRouteText(r, hostById) : r?.domain || r?.displayRemark || r?.remark || r?.description || ""; return <button key={val} type="button" onClick={() => handleFilterResourceChange(val)} className={`action-menu-item pearl-button flex min-h-9 w-full flex-col justify-center rounded-[4px] px-2 text-left ${filterResource === val ? "bg-accent text-accent-foreground" : "hover:bg-muted"}`}><span className="truncate text-xs font-medium">{r?.name || `${scopeLabels[resMenuType]} #${r?.id}`}</span>{detail ? <span className="truncate text-[11px] tabular-nums text-muted-foreground">{detail}</span> : null}</button>; }) : <div className="px-2 py-6 text-center text-xs text-muted-foreground">{t("暂无可筛选的")}{scopeLabels[resMenuType]}</div>}
                    </div>
                  </div>
                </div></DropdownMenuContent>
              </DropdownMenu>
              <Select value={String(rulePageSize)} onValueChange={(v) => { const n = Number(v) as RulePageSize; if (PAGE_SIZE_OPTS.includes(n)) { setRulePageSize(n); storeRulePageSize(n); } }}><SelectTrigger aria-label={t("每页数量")} className="h-9 w-full shrink-0 whitespace-nowrap text-xs tabular-nums sm:w-auto"><SelectValue placeholder={t("每页数量")} /></SelectTrigger><SelectContent>{PAGE_SIZE_OPTS.map((ps) => <SelectItem key={ps} value={String(ps)} className="tabular-nums">{t("每页 ")}{ps}{t(" 条")}</SelectItem>)}</SelectContent></Select>
            </div>
          </div>
          <Tabs value={ruleCategory} onValueChange={handleRuleCategoryChange}><SlidingTabsList items={categoryItems} activeValue={ruleCategory} onValueChange={handleRuleCategoryChange} ariaLabel={t("转发规则分类")} minItemWidthRem={6} /></Tabs>
        </div>
      )}
      {selectedRuleIds.length > 0 && (
        <div role="region" aria-label={t("批量操作")} className="flex flex-wrap items-center justify-between gap-3 rounded-[8px] bg-card bg-clip-padding px-4 py-3 [box-shadow:0_0_0_1px_color-mix(in_srgb,var(--foreground)_18%,transparent),var(--geist-shadow-elevated)]">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-2 text-[13px] font-[450] tabular-nums text-foreground"><span className="inline-flex size-2 rounded-full bg-[#297a3a] dark:bg-[#3dd68c]" aria-hidden="true" />{t("已选 {0} 条规则", [selectedRuleIds.length])}</span>
            <div className="flex flex-wrap items-center gap-1" data-hit-gap-row="sm">
              <Button type="button" variant="outline" size="sm" className="h-8 px-2 text-xs" disabled={inlineBusy || selectingAll || copyWorking || !selectablePageIds.length} onClick={() => toggleSelIds(selectablePageIds, !allPageSel)}>{t(allPageSel ? "取消本页" : "全选本页")}</Button>
              {filteredTotal > selectablePageIds.length && <SpinButton type="button" variant="outline" size="sm" pending={selectingAll} icon={<CheckCircleIcon className="h-3.5 w-3.5 shrink-0" />} iconClassName="h-3.5 w-3.5" className="h-8 gap-1 px-2 text-xs tabular-nums" disabled={inlineBusy || selectingAll || copyWorking} onClick={() => void handleSelectAllFiltered()}>{t("全选筛选结果 ({0})", [filteredTotal])}</SpinButton>}
              <Button type="button" variant="ghost" size="sm" className="h-8 px-2 text-xs text-muted-foreground hover:text-foreground" disabled={inlineBusy || selectingAll || copyWorking} onClick={() => setSelectedRuleIds([])}>{t("清空选择")}</Button>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2" data-hit-gap-row="md">
            {BATCH_OPS.map(([op, lbl, Icon]) => withTip(
              <Button type="button" variant="outline" size="sm" className="h-8 gap-2 px-3 text-xs" disabled={inlineBusy || selectingAll || copyWorking || !writableSelIds.length} onClick={() => { const ids = Array.from(new Set(writableSelIds)); void runBatchStatus(ids, op, setInlineBusy, (failed) => { const fSet = new Set(failed); setSelectedRuleIds((p) => updateSelIds(p, { type: "deselect", ids: ids.filter((id) => !fSet.has(id)) })); }); }}><Icon className="h-3.5 w-3.5 shrink-0" />{t(lbl)}</Button>,
              !writableSelIds.length ? t("管理员自定义规则仅可查看，请联系管理员修改") : undefined, op,
            ))}
            {withTip(<Button type="button" variant="destructive" size="sm" className="h-8 gap-2 px-3 text-xs" disabled={inlineBusy || selectingAll || copyWorking || !writableSelIds.length} onClick={() => void runBatchDelete(writableSelIds, setInlineBusy)}><IconSwitch active={inlineBusy} activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-3.5 w-3.5 shrink-0" />} inactiveIcon={<TrashIcon className="h-3.5 w-3.5 shrink-0" />} className="h-3.5 w-3.5" />{t("删除")}</Button>, !writableSelIds.length ? t("管理员自定义规则仅可查看，请联系管理员修改") : undefined, "delete")}
          </div>
        </div>
      )}
      <div>
        {rulePageQuery.isError ? <QueryErrorCard message={translateErrorNotificationText(rulePageQuery.error?.message || "加载转发规则失败")} onRetry={() => void rulePageQuery.refetch()} />
          : isLoading || (!statusSnapshotReady && !hasCachedStatus) ? <DataSectionLoading label={t(isLoading ? "正在加载转发规则" : "正在加载规则状态")} />
          : filteredRules.length > 0 ? <>
            {effectiveViewMode === "card" ? renderCardCollection(false) : <>
              {renderCardCollection(true)}
              <Card className="hidden sm:block"><CardContent className="p-0"><div className="overflow-x-auto">
                <Table ref={ruleTableRef} className="table-fixed" style={tableLayoutStyle(effectiveCols, ["44px", "36px"])}>
                  <ResizableColGroup columns={effectiveCols} prefixClasses={["w-[44px]", "w-[36px]"]} />
                  <ResizableTableHeader columns={effectiveCols} rowClassName="hover:bg-transparent" headClassName="px-3 text-center" prefixHeads={<><TableHead className="sticky left-0 z-20 w-[44px] bg-card px-2 text-center"><ListSettings columns={tableLayout.allColumns} layout={tableLayout.layout} onChange={tableLayout.setLayout} onReset={tableLayout.reset} /></TableHead><TableHead className="w-[36px] px-2 text-center [&:has([role=checkbox])]:pr-2"><div className="flex items-center justify-center" onClick={(e) => e.stopPropagation()}><Checkbox aria-label={t("全选当前页")} className="after:-inset-2 [@media(pointer:coarse)]:after:-inset-4" checked={allPageSel} indeterminate={somePageSel && !allPageSel} disabled={!selectablePageIds.length || inlineBusy || selectingAll || copyWorking} onCheckedChange={(c) => toggleSelIds(selectablePageIds, Boolean(c))} /></div></TableHead></>} onResize={(id, w) => tableLayout.setLayout({ ...tableLayout.layout, widths: { ...tableLayout.layout.widths, [id]: w } })} onReset={(id) => { const widths = { ...tableLayout.layout.widths }; delete widths[id]; tableLayout.setLayout({ ...tableLayout.layout, widths }); }} />
                  {groupCards ? <TableBody>{ruleGroups.map((g) => <Fragment key={g.type}><TableRow className="border-border bg-muted/35 hover:bg-muted/50"><TableCell colSpan={tableLayout.columns.length + 2} className="p-1">{renderGroupHeader(g, true)}</TableCell></TableRow>{!collapsed[g.type] && g.rules.map((r: any) => renderTableRow(r))}</Fragment>)}</TableBody>
                    : <SortableReorderContext sortable={ruleSortable} ids={pagedRules.map((r: any) => Number(r.id))} strategy="vertical" restrictToList><TableBody>{pagedRules.map((r: any) => <SortableItem key={r.id} id={Number(r.id)} disabled={ruleSortable.disabled} itemKind="row">{(s) => renderTableRow(r, sortingOn ? s : undefined)}</SortableItem>)}</TableBody></SortableReorderContext>}
                </Table>
              </div></CardContent></Card>
            </>}
            <PersistentPagination pagination={pagination} itemName={t("条规则")} className="mt-5" />
          </> : (
            <Card><CardContent className="p-0">
              {(rules && rules.length > 0) || ruleScopeTotal > 0 || hasFilter ? <div className="flex flex-col items-center justify-center py-16 text-muted-foreground"><FunnelIcon className="mb-3 h-9 w-9 opacity-30" /><h2 className="font-heading text-base font-[450] tracking-[-0.02em] text-balance text-foreground [text-box:trim-both_cap_alphabetic]">{t("没有匹配的规则")}</h2>{hasFilter && <Button type="button" variant="outline" size="sm" className="mt-4 gap-2" onClick={() => { setRuleSearch(""); setRuleCategory("all"); handleFilterResourceChange("all"); if (isAdmin) setFilterUser("self"); }}><XCircleIcon className="h-3.5 w-3.5" />{t("清除筛选")}</Button>}</div>
                : <div className="flex flex-col items-center justify-center px-4 py-20 text-center text-muted-foreground"><div className="mb-4 flex h-12 w-12 items-center justify-center rounded-[8px] border border-border bg-secondary/60 bg-clip-padding"><ArrowsLeftRightIcon className="h-6 w-6 opacity-50" /></div><h2 className="font-heading text-base font-[450] tracking-[-0.02em] text-balance text-foreground [text-box:trim-both_cap_alphabetic]">{t("暂无转发规则")}</h2>{!canCreateRule && <p className="mt-2 text-xs text-pretty text-muted-foreground">{t(isAdmin ? "请先添加主机并创建隧道或端口转发，再配置转发规则" : "当前账号没有可用的转发资源")}</p>}{canAdd && canCreateRule ? <Button onClick={() => openCreate()} variant="outline" size="sm" className="mt-4 gap-2"><PlusIcon className="h-3.5 w-3.5" />{t("创建第一条规则")}</Button> : !canCreateRule && isAdmin ? <div data-hit-gap-row="md" className="mt-4 flex flex-wrap items-center justify-center gap-2"><Button type="button" size="sm" onClick={() => setLocation("/hosts")} className="gap-2"><HardDrivesIcon className="h-4 w-4" />{t("添加主机")}</Button><Button type="button" size="sm" variant="outline" onClick={() => setLocation("/tunnels")} className="gap-2"><GraphIcon className="h-4 w-4" />{t("隧道管理")}</Button></div> : null}</div>}
            </CardContent></Card>
          )}
      </div>
      {trafficDetailRule && <TcpingDetailDialog ruleId={trafficDetailRule.id} ruleName={trafficDetailRule.name} isForwardChain={!!trafficDetailRule.isForwardChain} open={!!trafficDetailRule} onOpenChange={(v) => { if (!v) setTrafficDetailRule(null); }} />}
      {selfTestRule && <SelfTestDialog ruleId={selfTestRule.id} ruleName={selfTestRule.name} isUdpOnly={isUdpOnlyProtocol(selfTestDetail?.protocol)} sourceLabel={selfTestNodeData.sourceLabel} targetLabel={selfTestNodeData.targetLabel} nodeMeta={selfTestNodeData.nodeMeta} plannedSegments={selfTestNodeData.plannedSegments} open={!!selfTestRule} onOpenChange={(v) => { if (!v) setSelfTestRule(null); }} />}
      <Dialog open={showDialog} onOpenChange={(open) => { if (!open) resetForm(); setShowDialog(open); }}>
        <DialogContent className="max-h-[min(92svh,calc(100svh-1.5rem))] w-[calc(100vw-1rem)] grid-rows-[auto_minmax(0,1fr)_auto] gap-4 overflow-hidden p-4 sm:max-h-[min(92svh,calc(100svh-3rem))] sm:w-full sm:max-w-2xl sm:p-6">
          <DialogHeader><DialogTitle>{t(editingId ? "编辑规则" : "添加转发规则")}</DialogTitle>{!editingId && isAdmin && createOwnerUserId && <DialogDescription>{t("新增规则归属：")}{opOwnerLabel}</DialogDescription>}</DialogHeader>
          <div className="-mx-4 min-h-0 touch-pan-y scroll-pb-6 space-y-4 overflow-y-auto overscroll-contain px-4 py-1 sm:-mx-6 sm:px-6">
            <Tabs value={form.routeMode} onValueChange={(v) => setRouteMode(v as RuleRouteMode)} className="space-y-3"><SlidingTabsList items={routeTabItems} activeValue={form.routeMode} onValueChange={setRouteMode} ariaLabel={t("转发规则类型")} minItemWidthRem={6} fullWidth /></Tabs>
            <div className="space-y-3">
              {form.routeMode === "tunnel" && <div className="space-y-2">
                <div className="flex min-h-5 items-center"><Label>{t("使用隧道")}</Label></div>
                <Select value={form.tunnelId ? String(form.tunnelId) : undefined} disabled={!availableTunnels.length} onValueChange={(v) => { const id = Number(v), tun = id ? tunnelById.get(id) : null; setForm({ ...form, tunnelId: id, hostId: tun ? tun.entryHostId : null }); }}><SelectTrigger><SelectValue placeholder={t("请选择隧道")} /></SelectTrigger><SelectContent>{availableTunnels.map((tun: any) => <SelectItem key={tun.id} value={String(tun.id)} textValue={tunText(tun)}>{renderTunOpt(tun)}</SelectItem>)}</SelectContent></Select>
                {!availableTunnels.length && <p className="text-xs text-pretty text-muted-foreground">{t("暂无可用隧道，请先在隧道管理中创建隧道。")}</p>}
                {selectedTunnel && <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-2 text-xs text-muted-foreground"><div className="flex min-w-0 flex-wrap items-center gap-2">{renderTunRoute(selectedTunnel, true)}</div>{sourcePortRangeText && <span className="inline-flex h-5 shrink-0 items-center rounded-[4px] bg-secondary/75 bg-clip-padding px-2 font-mono tabular-nums text-foreground [text-box:trim-both_cap_alphabetic]">{t("端口 ")}{sourcePortRangeText}</span>}</div>}
              </div>}
              {isFgMode && <div className="space-y-2">
                <div className="flex min-h-5 items-center"><Label>{routeUseLabel(form.routeMode, isLegacyEdit)}</Label></div>
                <Select value={form.forwardGroupId ? String(form.forwardGroupId) : undefined} disabled={!formGroups.length} onValueChange={(v) => { const id = Number(v), g = id ? forwardGroupById.get(id) : null; setForm({ ...form, forwardGroupId: id, forwardType: fgForwardType(g, form.forwardType), hostId: null, tunnelId: null, failoverEnabled: isChainGroup(g) ? false : form.failoverEnabled }); }}><SelectTrigger><SelectValue placeholder={routePrompt(form.routeMode)} /></SelectTrigger><SelectContent>{formGroups.map((g: any) => <SelectItem key={g.id} value={String(g.id)} textValue={fgText(g)}>{renderFgOpt(g)}</SelectItem>)}</SelectContent></Select>
                {isLegacyEdit && form.routeMode === "local" && <p className="text-xs text-pretty text-muted-foreground">{t("旧版端口转发规则需要选择新版端口转发，保存后会保留当前目标地址和端口配置。")}</p>}
                {form.routeMode === "local" && !canUseLocal && <p className="text-xs text-pretty text-muted-foreground">{t("暂无可用端口转发，请先在隧道管理中创建并启用。")}</p>}
                {selectedFg && <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-2 text-xs text-muted-foreground"><div className="flex min-w-0 flex-wrap items-center gap-2"><Badge variant="outline" className="h-5 font-mono text-[11px] font-normal">{FORWARD_TYPE_LABELS[effRouteFt] || effRouteFt}</Badge>{renderChips(selectedFg.members || [], "inline-flex h-5 items-center rounded-[4px] bg-secondary/75 bg-clip-padding px-2 text-foreground [text-box:trim-both_cap_alphabetic]")}</div>{sourcePortRangeText && <span className="inline-flex h-5 shrink-0 items-center rounded-[4px] bg-secondary/75 bg-clip-padding px-2 font-mono tabular-nums text-foreground [text-box:trim-both_cap_alphabetic]">{t("端口 ")}{sourcePortRangeText}</span>}</div>}
              </div>}
            </div>
            <div className="grid min-w-0 grid-cols-1 items-start gap-3 sm:grid-cols-2 [&>*]:min-w-0">
              <div className={cn("space-y-2", !isFgMode && form.routeMode === "local" && "sm:col-span-2")}><div className="flex min-h-5 items-center"><Label>{t("规则名称")}</Label></div><Input placeholder={t("例如: Web 服务转发")} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
              {!isFgMode && form.routeMode === "local" && (() => {
                const ht = (selectedHost as any)?.forwardTools as Partial<Record<ForwardType, boolean>> | undefined, hr = (selectedHost as any)?.forwardToolReasons as Partial<Record<ForwardType, string>> | undefined;
                const jfUnsup = Boolean(selectedHost) && (ht?.justforward === false || (Boolean((selectedHost as any)?.isOnline) && ht?.justforward === undefined));
                return <div className="space-y-2"><div className="flex min-h-5 items-center"><Label>{t("转发工具")}</Label></div><Select value={form.forwardType} onValueChange={(v) => setForm({ ...form, forwardType: v as any, tunnelId: null })}><SelectTrigger><SelectValue /></SelectTrigger><SelectContent>{usableFts.map((ft) => { const dis = ft === "justforward" && jfUnsup; return <SelectItem key={ft} value={ft} disabled={dis}>{FORWARD_TYPE_LABELS[ft]}{dis ? ` (${t("当前主机不支持")})` : ""}</SelectItem>; })}</SelectContent></Select>{jfUnsup && hr?.justforward && <p className="text-[11px] text-pretty text-muted-foreground">{hr.justforward}</p>}</div>;
              })()}
              <div className="space-y-2">
                <div className="flex min-h-5 items-center justify-between gap-2"><Label>{t("源端口")}</Label>{hasPortRes && sourcePortRangeText && <span className="truncate font-mono text-[11px] tabular-nums text-kumo-subtle" title={t("允许端口范围: {0}", [sourcePortRangeText])}>{t("允许端口范围: {0}", [sourcePortRangeText])}</span>}</div>
                <div className="flex items-center gap-2">
                  <div className="relative min-w-0 flex-1">
                    <Input type="text" pattern="[0-9]*" placeholder={t("留空自动分配")} value={form.sourcePort || ""} inputMode="numeric" onChange={(e) => { portCheckRef.current += 1; setPortRangeErr(null); setPortStatus("idle"); setForm({ ...form, sourcePort: parseInt(e.target.value) || 0 }); }} className={cn("pr-20 font-mono tabular-nums", portStatus === "used" ? "border-destructive/50 ring-1 ring-destructive/20" : portStatus === "available" ? "border-[#297a3a]/45 ring-1 ring-[#297a3a]/15 dark:border-[#3dd68c]/45 dark:ring-[#3dd68c]/15" : "")} />
                    {portStatus !== "idle" && <WithTip tip={portStatusHint?.title}><div className={cn("absolute right-3 top-1/2 inline-flex max-w-[5rem] -translate-y-1/2 items-center gap-1 text-[11px] font-medium", portStatus === "checking" ? "text-muted-foreground" : portStatus === "used" ? "text-destructive" : "text-[var(--ink-terminal)]")}><IconMorph activeKey={portStatus} className="h-3.5 w-3.5 shrink-0" items={[{ key: "checking", icon: <SpinnerGapIcon className="justforward-icon-spin h-3.5 w-3.5" /> }, { key: "used", icon: <XCircleIcon className="h-3.5 w-3.5" /> }, { key: "available", icon: <CheckCircleIcon className="h-3.5 w-3.5" /> }]} /><span className="truncate">{portStatus === "checking" ? t("检测中") : portStatusHint?.text || t(portStatus === "used" ? "不可用" : "可用")}</span></div></WithTip>}
                  </div>
                  <TipIconButton variant="outline" label={t("随机分配端口")} icon={<ShuffleIcon className="h-4 w-4 shrink-0" />} className="h-9 w-9 shrink-0" wrapDisabled disabled={isFgMode ? !form.forwardGroupId : !form.hostId} onClick={() => void handleRandomPort()} />
                </div>
                <div className="min-h-4">{(portCfgErr || portRangeErr) && <p role="status" aria-live="polite" className="text-xs leading-4 text-pretty text-destructive" data-testid="rule-port-diagnostic">{translateErrorNotificationText(portCfgErr || portRangeErr || "")}</p>}</div>
              </div>
            </div>
            <Field label={<>{t("远程地址")} <span className="text-destructive">*</span></>} extra={remoteCount > 1 && <Badge variant="secondary" className="h-5 px-2 text-[11px] font-normal tabular-nums">{t("共 {0} 个地址", [remoteCount])}</Badge>} hint={<div className="min-h-4">{parsedRemote.error && <p role="status" aria-live="polite" className="text-xs leading-4 text-pretty text-destructive">{parsedRemote.error}</p>}</div>}>
              <Textarea rows={3} className="min-h-24 font-mono text-sm leading-relaxed tabular-nums" spellCheck={false} placeholder={"192.168.1.1:3000\n[2001:db8::1]:443\nexample.com:8000"} value={form.remoteAddressesText} onChange={(e) => { const txt = e.target.value, p = parseRemoteAddressesInput(txt), f = p.targets[0]; setForm((prev) => ({ ...prev, remoteAddressesText: txt, targetIp: f?.targetIp ?? "", targetPort: f?.targetPort ?? 0, failoverEnabled: p.targets.length > 1 })); }} />
            </Field>
            {kernelWarn && <WarningBanner text={kernelWarn} className="text-sm" />}
            {remoteCount > 1 && !canUseMb && <WarningBanner text={mbDisabledText} />}
            {canUseMb && <Field label={t("负载策略")}>
              <Select value={form.failoverStrategy} onValueChange={(r) => setForm((p) => ({ ...p, failoverEnabled: parseRemoteAddressesInput(p.remoteAddressesText).targets.length > 1, failoverStrategy: normFailover(r) }))}>
                <SelectTrigger className="h-9 w-full"><SelectValue /></SelectTrigger>
                <SelectContent>
                  {currentUnsupportedFailoverOpt && <SelectItem value={currentUnsupportedFailoverOpt.value} disabled>{currentUnsupportedFailoverOpt.label} ({t("当前引擎不支持")})</SelectItem>}
                  {supportedFailoverOpts.map((o) => <SelectItem key={o.value} value={o.value}>{o.label}</SelectItem>)}
                </SelectContent>
              </Select>
              {failoverStrategyUnsupported && <div role="alert" data-testid="rule-unsupported-lb-strategy" className="rounded-[4px] border border-destructive/40 bg-destructive/5 bg-clip-padding px-3 py-2 text-xs leading-5 text-pretty text-destructive">{tunnelUdpIpHashUnsupported ? t("Realm TCP / JustForward 隧道的 UDP 多目标转发无法在出口保留客户端源 IP，不支持 IP 哈希策略，请切换其他负载策略或改用 GOST 隧道") : t("当前转发引擎不支持所选负载策略，请切换为支持的策略")}</div>}
            </Field>}
            {canUseMb && mbEngines.includes("justforward") && remoteCount > 1 && form.failoverStrategy === "fallback" && form.protocol !== "tcp" && (
              <div className="flex items-start justify-between gap-3 rounded-[4px] border border-border bg-secondary/40 bg-clip-padding px-3 py-2">
                <div className="space-y-0.5">
                  <Label htmlFor="rule-udp-expect-reply" className="text-xs font-medium">{t("UDP 主备无回复自动切换")}</Label>
                  <p className="text-[11px] leading-4 text-pretty text-muted-foreground">{t("仅适用于需要后端返回响应的 UDP 协议（如 DNS / RPC）。单向 UDP 流量请保持关闭，避免误判故障。")}</p>
                </div>
                <Switch id="rule-udp-expect-reply" checked={form.udpExpectReply} onCheckedChange={(checked) => setForm((p) => ({ ...p, udpExpectReply: checked }))} />
              </div>
            )}
            {isAdmin && <RuleLimitsForm key={`${showDialog}-${editingId}`} value={form.limits} onChange={(limits) => setForm((p) => ({ ...p, limits }))} />}
          </div>
          <DialogActions onCancel={() => { setShowDialog(false); resetForm(); }} onSubmit={() => void handleSubmit()} pending={isPending} submitIcon={<CheckIcon className="h-4 w-4 shrink-0" />} submitLabel={t(isPending ? "处理中..." : editingId ? "保存" : "创建")} submitDisabled={isPending || !form.name || (!isFgMode && !form.hostId) || !remoteCount || !!parsedRemote.error || (remoteCount > 1 && !canUseMb) || portStatus === "used" || (form.routeMode === "local" && !canUseLocal) || (form.routeMode === "tunnel" && !form.tunnelId) || (isFgMode && !form.forwardGroupId)} />
        </DialogContent>
      </Dialog>
      <Dialog open={showExport} onOpenChange={setShowExport}>
        <DialogContent className="grid-rows-[auto_minmax(0,1fr)_auto] gap-3 overflow-hidden sm:max-w-2xl">
          <DialogHeader><DialogTitle className="flex items-center gap-2"><DownloadSimpleIcon className="h-5 w-5" />{t("导出转发数据")}</DialogTitle></DialogHeader>
          <div className="min-h-0 touch-pan-y space-y-4 overflow-x-hidden overflow-y-auto overscroll-contain px-1 py-1">
            {renderScopeFields({ scope: exportScope, resources: exportRes, resourceId: exportResId, showCounts: true, onScopeChange: (ns) => { exportPickedRef.current = true; setExportScope(ns); const list = getTransferRes(ns), m = list.find((r: any) => getRulesForScope(ns, String(r.id)).length > 0); setExportResId(m ? String(m.id) : list[0] ? String(list[0].id) : ""); }, onResourceChange: (v) => { exportPickedRef.current = true; setExportResId(v); } })}
            <Field label={t("导出内容")} extra={<span className="text-xs tabular-nums text-muted-foreground">{fullRulesQuery.isFetching && !fullRulesQuery.data ? t("读取中...") : t("共 {0} 条规则", [exportableRules.length])}</span>}><Textarea value={exportText} readOnly rows={10} spellCheck={false} placeholder={t("当前选择没有可导出的规则")} className="min-h-48 max-h-80 font-mono text-xs leading-relaxed tabular-nums" /></Field>
          </div>
          <DialogFooter data-hit-gap-row="md" className="gap-2 pt-2"><Button type="button" variant="outline" onClick={() => setShowExport(false)}>{t("关闭")}</Button><Button type="button" variant="outline" onClick={() => { if (!exportText) toast.error(t("当前选择没有可导出的规则")); else void copyWithFeedback("export", exportText, { success: t("已复制 {0} 条规则", [exportableRules.length]) }); }} disabled={!exportText} className="gap-2"><IconSwitch active={copiedKey === "export"} activeIcon={<CheckIcon className="h-4 w-4 text-[var(--ink-terminal)]" />} inactiveIcon={<CopyIcon className="h-4 w-4" />} className="h-4 w-4" />{t("复制内容")}</Button><Button type="button" onClick={handleDownloadExport} disabled={!exportText} className="gap-2"><DownloadSimpleIcon className="h-4 w-4" />{t("下载 TXT")}</Button></DialogFooter>
        </DialogContent>
      </Dialog>
      <Dialog open={showImport} onOpenChange={(open) => { if (!importing || taskEnqueued) setShowImport(open); }}>
        <DialogContent className="grid-rows-[auto_minmax(0,1fr)_auto] gap-3 overflow-hidden sm:max-w-2xl">
          <DialogHeader><DialogTitle className="flex items-center gap-2"><UploadSimpleIcon className="h-5 w-5" />{t("导入转发数据")}</DialogTitle></DialogHeader>
          <div className="min-h-0 touch-pan-y space-y-4 overflow-x-hidden overflow-y-auto overscroll-contain px-1 py-1">
            {renderScopeFields({ scope: importScope, resources: importRes, resourceId: importResId, disabled: importing, onScopeChange: (ns) => { setImportScope(ns); const f = getImportRes(ns)[0]; setImportResId(f ? String(f.id) : ""); }, onResourceChange: setImportResId })}
            {selImportRes && <div className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-border bg-secondary/45 bg-clip-padding px-3 py-2 text-xs text-muted-foreground"><div className="flex min-w-0 flex-wrap items-center gap-2"><Badge variant="outline" className="h-5 font-mono text-[11px] font-normal">{ftLabel(importFt)}</Badge>{!importMultiTarget && <span>{t("仅支持单目标地址")}</span>}</div><span className="shrink-0 font-mono tabular-nums text-foreground">{t("允许端口范围: {0}", [importPortRangeText])}</span></div>}
            <Field htmlFor="flux-import-textarea" label={t("导入数据")} extra={<div className="flex items-center gap-2"><input ref={importFileRef} key={importFileKey} type="file" accept=".txt,text/plain" onChange={handleLoadImportFile} disabled={importing} className="sr-only" /><Button type="button" variant="outline" size="sm" className="h-8 gap-2 px-3 text-xs" disabled={importing} onClick={() => importFileRef.current?.click()}><UploadSimpleIcon className="h-3.5 w-3.5 shrink-0" />{t("读取 TXT 文件")}</Button></div>}><Textarea id="flux-import-textarea" value={importText} onChange={(e) => setImportText(e.target.value)} disabled={importing} rows={8} spellCheck={false} placeholder={t("example.com:8080|Web 服务|10001\n[2001:db8::1]:443|IPv6 转发\n3.3.3.3:80,4.4.4.4:80|多目标负载|10002")} className="min-h-40 max-h-64 font-mono text-xs leading-relaxed tabular-nums" /></Field>
            {importResults.length > 0 && <Field label={t("导入结果")} extra={<span className="text-xs tabular-nums text-muted-foreground">{t("成功 {0} / 总计 {1}", [importResults.filter((i) => i.success).length, importResults.length])}</span>}><div className="max-h-48 space-y-1 overflow-y-auto rounded-[8px] border border-border bg-clip-padding p-1">{importResults.map((r) => <div key={`${r.lineNumber}-${r.line}`} className={cn("rounded-[4px] border bg-clip-padding px-3 py-2 text-xs", r.success ? GREEN_PILL_CLS : "border-destructive/30 bg-destructive/5 text-destructive")}><div className="flex items-start gap-2">{r.success ? <CheckCircleIcon className="mt-1 h-3.5 w-3.5 shrink-0" /> : <XCircleIcon className="mt-1 h-3.5 w-3.5 shrink-0" />}<div className="min-w-0 flex-1 space-y-1"><div className="flex items-center gap-2"><span className="shrink-0 font-mono font-medium tabular-nums">#{r.lineNumber}</span><code className="truncate font-mono tabular-nums text-foreground/80">{r.line}</code></div><p className="break-words text-pretty">{r.message}</p></div></div></div>)}</div></Field>}
          </div>
          <DialogActions onCancel={() => setShowImport(false)} cancelLabel={t(taskEnqueued ? "后台执行" : "关闭")} cancelDisabled={importing && !taskEnqueued} onSubmit={() => void handleImportRules()} pending={importing} submitIcon={<UploadSimpleIcon className="h-4 w-4 shrink-0" />} submitLabel={t("开始导入")} submitDisabled={!importText.trim() || !selImportRes || importing} />
        </DialogContent>
      </Dialog>
      <Dialog open={showCopyDialog} onOpenChange={(open) => (!copyWorking || taskEnqueued) && setShowCopyDialog(open)}>
        <DialogContent className="grid-rows-[auto_minmax(0,1fr)_auto] gap-3 overflow-hidden sm:max-w-[640px]">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2"><ClipboardTextIcon className="h-5 w-5" />{t("批量管理转发规则")}</DialogTitle>
            <div className="flex min-w-0 items-center gap-3 pt-2 text-left"><Label htmlFor="batch-manage-operation" className="shrink-0">{t("操作方式")}</Label><Select value={copyMode} onValueChange={(v) => { const m = v as BatchMode; if (copyWorking || m === copyMode || !hasAnyRules) return; setBatchStep(1); setCopyMode(m); if (m === "edit") { commitCopyTargets(copyTargetSelRef.current.scopeType, []); setBatchEdit(emptyBatchEdit()); } }} disabled={copyWorking}><SelectTrigger id="batch-manage-operation" className="min-w-0 flex-1"><SelectValue /></SelectTrigger><SelectContent>{BATCH_MODES.map((m) => <SelectItem key={m} value={m} disabled={!hasAnyRules}>{batchModeLabels[m]}</SelectItem>)}</SelectContent></Select></div>
          </DialogHeader>
          <div ref={copyBodyRef} className="-mx-1 min-h-0 touch-pan-y space-y-3 overflow-x-hidden overflow-y-auto overscroll-contain px-1 py-1">
            {batchSteps.length > 1 && <div className="flex items-center justify-between gap-2 text-sm font-medium"><span>{batchStepLabels[batchSteps[batchStep - 1]]}</span><span className="text-xs tabular-nums text-muted-foreground">{batchStep} / {batchSteps.length}</span></div>}
            {batchStep > 1 && <div className="flex min-w-0 items-center justify-between gap-2 rounded-[8px] bg-muted/40 bg-clip-padding px-3 py-2 text-sm tabular-nums"><span>{t("已选择 {0} 条规则", [copySelectedRules.length])}</span><Button type="button" size="sm" variant="ghost" className="h-8 shrink-0 px-2 text-xs" disabled={copyWorking} onClick={() => setBatchStep(1)}>{t("重新选择")}</Button></div>}
            {batchIsFinal && copyMode === "copy" ? (
              <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-3 rounded-[8px] border border-border bg-clip-padding p-3 text-sm tabular-nums">
                <dt className="text-muted-foreground">{t("操作")}</dt><dd>{t("批量复制")}</dd>
                <dt className="text-muted-foreground">{t("所属用户")}</dt><dd className="break-words">{opOwnerLabel}</dd>
                <dt className="text-muted-foreground">{t("目标资源")}</dt><dd className="min-w-0 space-y-1 break-words">{selCopyTargets.slice(0, 4).map((r: any) => <p key={r.id}>{transferResLabel(copyTargetScope, r)}</p>)}{selCopyTargets.length > 4 && <p className="text-xs tabular-nums text-muted-foreground">{t("共 {0} 个目标", [selCopyTargets.length])}</p>}</dd>
                <dt className="text-muted-foreground">{t("预计新增")}</dt><dd className="tabular-nums">{t("{0} 条规则", [copySelectedRules.length * selCopyTargets.length])}</dd>
                <dt className="text-muted-foreground">{t("端口冲突处理")}</dt><dd>{t(copyConflict === "auto" ? "自动分配新端口" : copyConflict === "skip" ? "跳过冲突规则" : "遇到冲突时报错")}</dd>
              </dl>
            ) : copyMode === "operate" ? (
              <div className="space-y-3">{batchRulePanel}<div role="status" aria-hidden={!copyWorking || undefined} className={cn("flex min-h-5 items-center gap-2 text-xs text-muted-foreground transition-opacity duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none", copyWorking ? "opacity-100" : "pointer-events-none opacity-0")}><SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />{t("处理中...")}</div></div>
            ) : batchStep === 1 ? batchRulePanel : copyMode === "edit" ? (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2"><Label>{t("批量编辑内容")}</Label><div className="inline-flex shrink-0 items-center gap-2 self-start whitespace-nowrap rounded-full border border-border bg-secondary bg-clip-padding px-3 py-1 font-mono text-[11px] text-foreground [text-box:trim-both_cap_alphabetic]">{t(hasBatchChanges ? "按填写项替换" : "未设置替换项")}</div></div>
                <div className="space-y-3 rounded-[8px] border border-border bg-muted/20 bg-clip-padding p-3">
                  <div className="flex items-center justify-between gap-2"><Label className="text-sm">{t("替换入口资源")}</Label><span className="text-xs text-muted-foreground">{t(hasBatchRoute ? "已设置新入口" : "保持原入口")}</span></div>
                  <div className="space-y-2"><Label>{t("入口类型")}</Label><Select value={batchEdit.routeMode} onValueChange={(v) => { const m = v as RuleRouteMode; if (m !== batchEdit.routeMode && (m === "local" ? canUseLocal : m === "tunnel" && canUseGost)) setBatchEdit((p) => ({ ...p, routeMode: m, forwardType: m === "tunnel" ? "gost" : p.forwardType, tunnelId: null, forwardGroupId: null })); }} disabled={copyWorking}><SelectTrigger className="h-9 text-xs"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="tunnel" disabled={!canUseGost}>{t("隧道转发")}</SelectItem><SelectItem value="local" disabled={!canUseLocal}>{t("端口转发")}</SelectItem></SelectContent></Select></div>
                  {batchEdit.routeMode === "tunnel" ? <div className="space-y-2"><Label>{t("使用隧道")}</Label><Select value={batchEdit.tunnelId ? String(batchEdit.tunnelId) : "none"} disabled={copyWorking} onValueChange={(v) => { const nid = v === "none" ? null : Number(v), nt = nid ? tunnelById.get(nid) : null; setBatchEdit((p) => ({ ...p, tunnelId: nid, forwardGroupId: null, forwardType: tunnelRuleForwardType(nt) })); }}><SelectTrigger className="h-9 text-xs"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="none">{t("不替换入口")}</SelectItem>{supportedTunnels.map((tun: any) => <SelectItem key={tun.id} value={String(tun.id)} textValue={tunText(tun)}>{renderTunOpt(tun)}</SelectItem>)}</SelectContent></Select>{selBatchTun && <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">{renderTunRoute(selBatchTun, true)}<span className="inline-flex h-5 items-center rounded-[4px] bg-card bg-clip-padding px-2 [box-shadow:var(--geist-shadow-subtle-2)] [text-box:trim-both_cap_alphabetic]">{getTunDisp(selBatchTun).shortLabel}</span></div>}</div>
                    : <div className="space-y-2"><Label>{routeUseLabel(batchEdit.routeMode)}</Label><Select value={batchEdit.forwardGroupId ? String(batchEdit.forwardGroupId) : "none"} disabled={copyWorking} onValueChange={(v) => { const nid = v === "none" ? null : Number(v), g = nid ? forwardGroupById.get(nid) : null; setBatchEdit((p) => ({ ...p, forwardGroupId: nid, tunnelId: null, forwardType: fgForwardType(g, p.forwardType) })); }}><SelectTrigger className="h-9 text-xs"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="none">{t("不替换入口")}</SelectItem>{batchEditGroups.map((g: any) => <SelectItem key={g.id} value={String(g.id)} textValue={fgText(g)}>{renderFgOpt(g)}</SelectItem>)}</SelectContent></Select>{selBatchFg && <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">{renderChips(selBatchFg.members || [], "inline-flex h-5 items-center rounded-[4px] bg-card bg-clip-padding px-2 [box-shadow:var(--geist-shadow-subtle-2)] [text-box:trim-both_cap_alphabetic]")}</div>}</div>}
                </div>
                <div className="space-y-3 rounded-[8px] border border-border bg-muted/20 bg-clip-padding p-3">
                  <div className="flex items-center justify-between gap-2"><Label className="text-sm">{t("替换目标地址")}</Label><span className="text-xs text-muted-foreground">{t(hasBatchIp || hasBatchPort ? "按填写项替换" : "保持原目标")}</span></div>
                  <div className="grid gap-3 sm:grid-cols-2"><div className="space-y-2"><Label>{t("目标地址")}</Label><Input placeholder={t("留空则保持原目标地址")} value={batchEdit.targetIp} onChange={(e) => setBatchEdit((p) => ({ ...p, targetIp: e.target.value }))} disabled={copyWorking} /></div><div className="space-y-2"><Label>{t("目标端口")}</Label><Input type="number" min={1} max={65535} step={1} className="font-mono tabular-nums" placeholder={t("留空则保持原目标端口")} value={batchEdit.targetPort || ""} onChange={(e) => setBatchEdit((p) => ({ ...p, targetPort: parseInt(e.target.value) || 0 }))} disabled={copyWorking} /></div></div>
                </div>
                {renderConflictSelect(!hasBatchRoute)}
              </div>
            ) : (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2"><Label>{t("复制目标")}</Label><div className={cn("inline-flex shrink-0 items-center gap-2 self-start whitespace-nowrap rounded-full border bg-clip-padding px-3 py-1 font-mono text-[11px] tabular-nums [text-box:trim-both_cap_alphabetic]", GREEN_PILL_CLS)}><span>{t("已选目标")}</span><span className="inline-flex h-5 items-center rounded-full bg-card px-2 tabular-nums">{selCopyTargets.length}</span></div></div>
                <div className="grid gap-2 sm:grid-cols-[10rem_minmax(0,1fr)]"><Select value={copyTargetScope} disabled={copyWorking} onValueChange={(v) => { commitCopyTargets(v as RuleTransferScopeType, []); setCopyTargetSearch(""); }}><SelectTrigger className="h-9 text-xs"><SelectValue /></SelectTrigger><SelectContent>{scopeOpts.map((o) => <SelectItem key={o.value} value={o.value}>{o.label}</SelectItem>)}</SelectContent></Select><SearchInput value={copyTargetSearch} onChange={setCopyTargetSearch} disabled={copyWorking} placeholder={t("查找") + scopeLabels[copyTargetScope]} clearLabel={t("清空目标查找")} /></div>
                {renderConflictSelect(copyWorking)}
                <div className="flex flex-wrap items-center gap-2" data-hit-gap-row="md"><Button type="button" variant="outline" size="sm" className="h-8 px-2 text-xs" disabled={!filteredCopyTargets.length || copyWorking} onClick={() => { const vis = filteredCopyTargets.map((r: any) => Number(r.id)), cur = copyTargetSelRef.current, ids = cur.scopeType === copyTargetScope ? cur.resourceIds : [], idSet = new Set(ids); commitCopyTargets(copyTargetScope, updateSelIds(ids, vis.length > 0 && vis.every((id) => idSet.has(id)) ? { type: "deselect", ids: vis } : { type: "selectAll", ids: vis })); }}>{t(allCopyTargetsSel ? "取消" : "全选")}</Button><Button type="button" variant="ghost" size="sm" className="h-8 px-2 text-xs" onClick={() => commitCopyTargets(copyTargetScope, [])} disabled={!copyTargetIds.length || copyWorking}>{t("清空目标")}</Button><span className="text-xs text-muted-foreground tabular-nums">{filteredCopyTargets.length}{t(" 项")}</span></div>
                <div className="space-y-1 rounded-[8px] border border-border bg-clip-padding p-1">{filteredCopyTargets.length ? filteredCopyTargets.map((r: any) => { const checked = copyTargetIdSet.has(Number(r.id)); return <label key={`${copyTargetScope}:${r.id}`} className={CHECK_ROW_CLS(checked)}><Checkbox aria-label={String(r.name || r.id)} className="mt-1" checked={checked} disabled={copyWorking} onCheckedChange={(c) => { const cur = copyTargetSelRef.current, ids = cur.scopeType === copyTargetScope ? cur.resourceIds : []; commitCopyTargets(copyTargetScope, !c ? updateSelIds(ids, { type: "deselect", ids: [Number(r.id)] }) : updateSelIds(ids, { type: "selectAll", ids: [Number(r.id)] })); }} /><span className="min-w-0 flex-1">{renderTransferOpt(copyTargetScope, r, true)}</span></label>; }) : <div className="py-10 text-center text-sm text-muted-foreground">{t("没有可选择的")}{scopeLabels[copyTargetScope]}</div>}</div>
                <div className={cn("rounded-[8px] border bg-clip-padding px-3 py-2 text-xs leading-5 tabular-nums", GREEN_PILL_CLS)}>{selCopyTargets.length ? <><span className="font-medium">{t("本次复制目标：")}</span><span>{selCopyTargets.slice(0, 4).map((r: any, i: number) => <span key={`${copyTargetScope}-sum-${r.id}`}>{i > 0 ? "、" : ""}{transferResLabel(copyTargetScope, r)} (#{Number(r.id)})</span>)}{selCopyTargets.length > 4 ? t(" 等 {0} 个目标", [selCopyTargets.length]) : ""}</span></> : <span>{t("尚未选择复制目标")}</span>}</div>
              </div>
            )}
          </div>
          <DialogFooter data-hit-gap-row="md" className="gap-2 pt-2 sm:justify-between">
            {taskEnqueued ? <Button variant="outline" onClick={() => setShowCopyDialog(false)}>{t("后台执行")}</Button>
              : copyMode === "operate" ? <div className="flex w-full flex-wrap items-center justify-between gap-2"><div data-hit-gap-row="md" className="grid w-full grid-cols-2 gap-2 sm:flex sm:w-auto sm:flex-wrap">{BATCH_OPS.map(([op, lbl, Icon]) => <Button key={op} variant="outline" onClick={() => !copyWorking && copySelectedRules.length && void runBatchStatus(copySelectedRules.map((r: any) => Number(r.id)), op, setCopyWorking, setCopyRuleIds, true)} disabled={copyWorking || !copySelectedRules.length}><Icon className="h-4 w-4 shrink-0" />{t(lbl)}</Button>)}<Button variant="destructive" onClick={() => !copyWorking && (copySelectedRules.length ? void runBatchDelete(copySelectedRules.map((r: any) => Number(r.id)), setCopyWorking, showCopyDialog) : toast.error(t("请选择要删除的规则")))} disabled={copyWorking || !copySelectedRules.length}><TrashIcon className="h-4 w-4 shrink-0" />{t("删除所选")}</Button></div><Button variant="outline" className="w-full sm:w-auto" disabled={copyWorking} onClick={() => setShowCopyDialog(false)}>{t("关闭")}</Button></div>
              : !batchIsFinal ? <><Button variant="outline" disabled={copyWorking} onClick={() => (batchStep > 1 ? setBatchStep(batchStep - 1) : setShowCopyDialog(false))}>{t(batchStep > 1 ? "上一步" : "取消")}</Button><Button type="button" disabled={!batchCanAdvance} onClick={() => setBatchStep(batchStep + 1)}>{t("下一步")}</Button></>
              : <><Button variant="outline" onClick={() => setBatchStep(batchStep - 1)} disabled={copyWorking}>{t("上一步")}</Button><div data-hit-gap-row="md" className="flex flex-wrap gap-2"><Button variant="outline" onClick={() => setShowCopyDialog(false)} disabled={copyWorking}>{t("取消")}</Button><Button type="button" variant={copyMode === "edit" ? "default" : "outline"} className="gap-2" onClick={copyMode === "edit" ? handleBatchEdit : handleCopyRules} disabled={copyMode === "edit" ? copyWorking || !copySelectedRules.length || !hasBatchChanges : !canAdd || copyWorking || !copySelectedRules.length || !selCopyTargets.length}><IconMorph activeKey={copyWorking ? "pending" : copyMode === "edit" ? "edit" : "copy"} className="h-4 w-4" items={[{ key: "pending", icon: <SpinnerGapIcon className="justforward-icon-spin h-4 w-4" /> }, { key: "edit", icon: <PencilSimpleIcon className="h-4 w-4" /> }, { key: "copy", icon: <ClipboardTextIcon className="h-4 w-4" /> }]} />{t(copyMode === "edit" ? "应用批量编辑" : "复制所选规则")}</Button></div></>}
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
