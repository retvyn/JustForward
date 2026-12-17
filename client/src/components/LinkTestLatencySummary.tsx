import { t as translateText, useLanguage } from "@/i18n";
import { translateErrorNotificationText } from "@/i18n/messages";
import { LatencyRating } from "@/components/LatencyRating";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { countryCodeToEmoji, type LinkTestNodeMeta } from "@/lib/linkTestNodeMeta";
import { cn } from "@/lib/utils";
import { useEffect, useMemo, useRef, type ReactNode } from "react";
import { SpinnerGapIcon } from "@phosphor-icons/react";

type ProbeHopMeta = { message?: string | null; method?: string | null; groupKey?: string | null; groupLabel?: string | null; fromHostId?: number | null; toHostId?: number | null; hopIndex?: number | null; hopCount?: number | null };
export type LinkTestDetail = ProbeHopMeta & { success: boolean; latencyMs: number | null; hopLabel?: string | null; routeLabel?: string | null; pending?: boolean | null };
export type ParsedLinkTestMessage = { kind?: string; message: string; details: LinkTestDetail[]; totalLatencyMs: number | null; tunnelProbeTimedOut?: boolean };
type ProbeSegment = ProbeHopMeta & { from: string; to: string; fromMeta?: LinkTestNodeMeta; toMeta?: LinkTestNodeMeta; success: boolean; latencyMs: number | null; pending?: boolean; idle?: boolean; latencyLabel?: string | null };
export type LinkTestPlannedSegment = ProbeHopMeta & { from: string; to: string; fromMeta?: LinkTestNodeMeta; toMeta?: LinkTestNodeMeta; success?: boolean; latencyMs?: number | null; pending?: boolean | null };
export type LinkTestEndpointIds = { fromHostId: number | null; toHostId: number | null; hopIndex: number | null; hopCount: number | null };
type ReconstructedChain = { key: string; entrySegments: ProbeSegment[]; convergenceLabel: string; convergenceMeta?: LinkTestNodeMeta; restSegments: ProbeSegment[] };
type IndexedProbeEdge = { index: number; segment: ProbeSegment; fromKey: string; toKey: string };

const intBound = (v: unknown, min: number) => { if (v == null || v === "") return null; const n = Number(v); return Number.isInteger(n) && n >= min ? n : null; };
const posInt = (v: unknown) => intBound(v, 1), nonNegInt = (v: unknown) => intBound(v, 0), strOrNull = (v: unknown) => (typeof v === "string" ? v : null);
const isNum = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v), hasLat = (d: LinkTestDetail) => isNum(d.latencyMs), isTimeoutMsg = (m: unknown) => /(?:超时|timeout)/i.test(String(m || ""));
const cleanLabel = (v: string) => String(v || "").replace(/^第\s*\d+\s*跳\s*/i, "").replace(/^\d+\s*\/\s*\d+\s*/, "").trim();
const normEp = (v: string) => cleanLabel(v).replace(/\s+/g, " ").trim().toLowerCase();
const isSelfLoop = (a: string, b: string) => { const f = normEp(a); return !!f && f === normEp(b); };
const withMetaLabel = (m: LinkTestNodeMeta | undefined, fb: string) => String(m?.label || "").trim() || fb;
const uniqLabels = (vals: string[]) => Array.from(new Set(vals.map((v) => String(v || "").trim()).filter(Boolean)));
const formatMs = (v: number | null | undefined) => { if (!isNum(v)) return "--"; const r = Math.round(Number(v) * 10) / 10; return `${Number.isInteger(r) ? r.toFixed(0) : r.toFixed(1)} ms`; };
const TONES = { testing: { line: "bg-foreground/60", text: "text-foreground", badge: "border-border text-foreground" }, idle: { line: "bg-border", text: "text-muted-foreground", badge: "border-border text-muted-foreground" }, ok: { line: "bg-[#297a3a]/70 dark:bg-[#3dd68c]/70", text: "text-[var(--ink-terminal)]", badge: "border-[#297a3a]/30 text-[var(--ink-terminal)] dark:border-[#3dd68c]/30" }, failed: { line: "bg-destructive/70", text: "text-destructive", badge: "border-destructive/30 text-destructive" } } as const;
const SpinLabel = ({ text }: { text: string }) => <span className="inline-flex items-center gap-1"><SpinnerGapIcon aria-hidden="true" className="h-3 w-3 shrink-0 animate-spin motion-reduce:animate-none" />{translateText(text)}</span>;
const LatVal = (latencyMs: number | null | undefined) => <LatencyRating latencyMs={latencyMs} emptyText="--" icon="none" className="text-sm" />;

export function parseLinkTestMessage(raw: unknown): ParsedLinkTestMessage {
  const text = typeof raw === "string" ? raw.trim() : "";
  if (!text) return { message: "", details: [], totalLatencyMs: null };
  try {
    const src = JSON.parse(text) as any;
    if (src && typeof src === "object") {
      const details: LinkTestDetail[] = Array.isArray(src.details) ? src.details.map((it: any) => ({ success: !!it?.success, latencyMs: typeof it?.latencyMs === "number" ? it.latencyMs : null, message: strOrNull(it?.message), hopLabel: strOrNull(it?.hopLabel), routeLabel: strOrNull(it?.routeLabel), method: strOrNull(it?.method), pending: it?.pending === true, groupKey: strOrNull(it?.groupKey), groupLabel: strOrNull(it?.groupLabel), fromHostId: posInt(it?.fromHostId), toHostId: posInt(it?.toHostId), hopIndex: nonNegInt(it?.hopIndex), hopCount: posInt(it?.hopCount) })) : [];
      return { kind: typeof src.kind === "string" ? src.kind : undefined, message: strOrNull(src.message) ?? strOrNull(src.error) ?? strOrNull(src.reason) ?? "", details, totalLatencyMs: typeof src.totalLatencyMs === "number" ? src.totalLatencyMs : null, tunnelProbeTimedOut: src.tunnelProbeTimedOut === true };
    }
  } catch { /* Plain text legacy results */ }
  return { message: text, details: [], totalLatencyMs: null };
}
export const hasPendingLinkTestDetails = (parsed: ParsedLinkTestMessage | null | undefined) => (parsed?.details || []).some((d) => d.pending === true);
export const formatLinkTestRoute = (detail: LinkTestDetail) => String(detail.routeLabel || detail.hopLabel || "链路").trim().replace(/^第\s*\d+\s*跳\s*/, "");
export function shortNodeLabel(value: string, maxLength = 14) {
  const text = String(value || "").trim() || "-", chars = Array.from(text);
  if (chars.length <= maxLength) return text;
  if (maxLength <= 4) return `${chars.slice(0, Math.max(1, maxLength - 1)).join("")}…`;
  const budget = maxLength - 1, maxTail = Math.min(7, Math.max(2, budget - 3)), m = text.match(/(?:[A-Za-z0-9]{1,6}[-_#]\d{1,4}|[-_#:]\s*[A-Za-z0-9]{1,6})$/);
  let tailLen = Math.min(maxTail, Math.min(6, Math.max(5, Math.floor(budget * 0.45))));
  if (m) { const ml = Array.from(m[0].trim()).length; if (ml >= 2 && ml <= maxTail) tailLen = ml >= 3 ? ml : Math.max(ml, Math.min(5, maxTail)); }
  const headLen = Math.max(2, budget - tailLen); tailLen = Math.max(1, budget - headLen);
  return `${chars.slice(0, headLen).join("").trimEnd() || chars[0]}…${chars.slice(chars.length - tailLen).join("").trimStart()}`;
}
function currentTotalBacksPlannedResult(parsed: ParsedLinkTestMessage, planned: LinkTestPlannedSegment[]) {
  const details = parsed.details || [];
  if (parsed.kind !== "forward-via-tunnel" || !isNum(parsed.totalLatencyMs) || !details.length || details.some((d) => d.pending || !d.success || !isNum(d.latencyMs))) return -1;
  const cands = planned.map((s, i) => ({ s, i })).filter(({ s }) => s.success === true && isNum(s.latencyMs) && s.pending !== true);
  return cands.length === 1 && Math.abs(details.reduce((acc, d) => acc + Number(d.latencyMs), 0) + Number(cands[0].s.latencyMs) - Number(parsed.totalLatencyMs)) <= 0.11 ? cands[0].i : -1;
}
function endpointKeys(label: string, meta?: LinkTestNodeMeta) {
  const keys = new Set<string>();
  for (const raw of [label, cleanLabel(label), meta?.label, ...String(meta?.address || "").split(/\s*\/\s*/)]) {
    const t = String(raw || "").trim();
    if (t) for (const c of [t, t.replace(/^目标\s+/i, "").trim(), t.replace(/^\[/, "").replace(/\]$/, "").trim()]) { const k = normEp(c); if (k) keys.add(k); }
  }
  return keys;
}
function epLabelsMatch(lL: string, lM: LinkTestNodeMeta | undefined, rL: string, rM: LinkTestNodeMeta | undefined) {
  const lK = endpointKeys(lL, lM), rK = endpointKeys(rL, rM), lk = normEp(lM?.label || lL), rk = normEp(rM?.label || rL);
  return lK.size > 0 && rK.size > 0 && ((!!lk && lk === rk) || Array.from(lK).some((k) => rK.has(k)));
}
function parseRouteEndpoints(detail: LinkTestDetail, idx: number) {
  const route = formatLinkTestRoute(detail).replace(/\s+/g, " ").trim(), parts = route.split(/\s*(?:->|→|=>|至|到)\s*/).map((s) => s.trim()).filter(Boolean);
  if (parts.length >= 2) return { from: cleanLabel(parts[0]), to: parts.slice(1).map(cleanLabel).join(" -> ") };
  const m = String(detail.hopLabel || "").replace(/\s+/g, " ").trim().match(/(?:(?:入口|出口)\s*)?(?:\d+\s*\/\s*\d+\s*)?(.+?)\s*->\s*(.+)$/);
  return m ? { from: cleanLabel(m[1]), to: cleanLabel(m[2]) } : { from: idx === 0 ? translateText("入口") : translateText("节点 {0}", [idx + 1]), to: route && route !== "链路" ? route : translateText("节点 {0}", [idx + 2]) };
}
export function getLinkTestDetailEndpointIds(detail: LinkTestDetail): LinkTestEndpointIds {
  let fromHostId = posInt(detail.fromHostId), toHostId = posInt(detail.toHostId), hopIndex = nonNegInt(detail.hopIndex), hopCount = posInt(detail.hopCount);
  for (const label of [detail.hopLabel, detail.routeLabel].map((v) => String(v || "").replace(/\s+/g, " ").trim()).filter(Boolean)) {
    if (hopIndex === null || hopCount === null) { const m = label.match(/^(\d+)\s*\/\s*(\d+)(?:\s|$)/); if (m) { hopIndex = Number(m[1]) - 1; hopCount = Number(m[2]); } }
    if (fromHostId === null || toHostId === null) { const e = label.match(/(?:^|\s)(\d+)\s*->\s*(\d+)(?:\s|$)/); if (e) { if (fromHostId === null) fromHostId = posInt(e[1]); if (toHostId === null) toHostId = posInt(e[2]); } }
  }
  return { fromHostId, toHostId, hopIndex, hopCount };
}
const lookupMeta = (meta: Record<string, LinkTestNodeMeta | undefined> | undefined, label: string) => { if (!meta) return undefined; const c = cleanLabel(label), a = c.replace(/^目标\s+/i, "").trim(); return meta[label] || meta[c] || meta[c.toLowerCase()] || meta[a] || meta[a.toLowerCase()]; };
const lookupTooltip = (tips: Record<string, ReactNode> | undefined, label: string, meta?: LinkTestNodeMeta) => { if (!tips) return null; const mL = String(meta?.label || ""); for (const c of [label, cleanLabel(label), normEp(label), mL, cleanLabel(mL), normEp(mL)]) { const k = c.trim(); if (k && tips[k]) return tips[k]; } return null; };
function getMultiSourceTotal(details: LinkTestDetail[]) {
  const vis = (details || []).filter((d) => d.pending || d.success || d.message || hasLat(d)), first = vis.length >= 2 ? parseRouteEndpoints(vis[0], 0).to : "";
  if (!first) return null;
  const init: LinkTestDetail[] = [];
  for (let i = 0; i < vis.length; i += 1) { const ep = parseRouteEndpoints(vis[i], i); if (ep.to !== first || vis[i].groupKey || isSelfLoop(ep.from, ep.to)) break; init.push(vis[i]); }
  if (init.length < 2 || uniqLabels(init.map((d, i) => parseRouteEndpoints(d, i).from)).length < 2) return null;
  const lats = vis.map((d) => (d.success && hasLat(d) ? Number(d.latencyMs) : null));
  return lats.some((v) => v === null) ? null : Math.max(...(lats as number[]).slice(0, init.length)) + (lats as number[]).slice(init.length).reduce((s, v) => s + v, 0);
}
const segKey = (s: Pick<ProbeSegment, "from" | "to" | "fromHostId" | "toHostId" | "hopIndex" | "hopCount" | "groupKey">) => [normEp(s.groupKey || ""), s.fromHostId ? `host:${s.fromHostId}` : normEp(s.from), s.toHostId ? `host:${s.toHostId}` : normEp(s.to), s.hopIndex ?? "", s.hopCount ?? ""].join(">");
const segHasConcrete = (s: ProbeSegment) => !s.idle && (s.pending === true || isNum(s.latencyMs) || !!s.message || s.success === false || !!s.latencyLabel);
const segNeedsCache = (s: ProbeSegment) => !s.idle && !s.pending && s.success && !isNum(s.latencyMs) && !s.message && !s.latencyLabel;
function mergeSegsWithCache(segs: ProbeSegment[], cached: ProbeSegment[]) {
  if (!segs.length || !cached.length) return segs;
  const used = new Set<number>();
  return segs.map((seg, idx) => {
    if (!segNeedsCache(seg)) return seg;
    const ci = cached.findIndex((c, i) => !used.has(i) && segHasConcrete(c) && !c.pending && (segKey(c) === segKey(seg) || (i === idx && (!seg.groupKey || !c.groupKey || seg.groupKey === c.groupKey) && ((!seg.fromHostId && !seg.toHostId) || (!!seg.fromHostId && seg.fromHostId === c.fromHostId) || (!!seg.toHostId && seg.toHostId === c.toHostId)) && (!seg.fromHostId || !c.fromHostId || seg.fromHostId === c.fromHostId) && (!seg.toHostId || !c.toHostId || seg.toHostId === c.toHostId) && (seg.hopIndex ?? null) === (c.hopIndex ?? null) && (seg.hopCount ?? null) === (c.hopCount ?? null) && epLabelsMatch(seg.from, seg.fromMeta, c.from, c.fromMeta) && epLabelsMatch(seg.to, seg.toMeta, c.to, c.toMeta))));
    if (ci < 0) return seg;
    used.add(ci); const c = cached[ci];
    return { ...seg, success: c.success, latencyMs: c.latencyMs, message: c.message, method: seg.method || c.method, pending: false, idle: false, latencyLabel: c.latencyLabel };
  });
}
function buildProbeSegments(inp: { parsed: ParsedLinkTestMessage; fallbackLatencyMs?: number | null; isSuccess: boolean; isTesting: boolean; sourceLabel?: string; targetLabel?: string; nodeMeta?: Record<string, LinkTestNodeMeta | undefined>; plannedSegments?: LinkTestPlannedSegment[] }): ProbeSegment[] {
  const details = inp.parsed.details || [];
  const resMeta = (hid: number | null, label: string, preferId: boolean, allowAlias = true) => { const a = hid ? lookupMeta(inp.nodeMeta, String(hid)) : undefined, b = allowAlias ? lookupMeta(inp.nodeMeta, label) : undefined; return preferId ? (a || b) : (b || a); };
  const detailSegs = (allowAlias = true) => details.map((d, i): ProbeSegment => {
    const ep = parseRouteEndpoints(d, i), ids = getLinkTestDetailEndpointIds(d), fromMeta = resMeta(ids.fromHostId, ep.from, true, allowAlias), toMeta = resMeta(ids.toHostId, ep.to, true, allowAlias);
    return { from: withMetaLabel(fromMeta, ep.from), to: withMetaLabel(toMeta, ep.to), ...ids, fromMeta, toMeta, success: !!d.success, latencyMs: d.success && hasLat(d) ? d.latencyMs : null, message: d.message || null, method: d.method || null, pending: d.pending === true, idle: false, groupKey: d.groupKey || null, groupLabel: d.groupLabel || null };
  });
  const planned = (inp.plannedSegments || []).map((s) => ({ ...s, from: cleanLabel(s.from), to: cleanLabel(s.to), groupKey: s.groupKey || null, groupLabel: s.groupLabel || null, fromHostId: posInt(s.fromHostId), toHostId: posInt(s.toHostId), hopIndex: nonNegInt(s.hopIndex), hopCount: posInt(s.hopCount) })).filter((s) => s.from && s.to && !isSelfLoop(s.from, s.to));
  const hasGrouped = planned.some((s) => !!s.groupKey);
  if (details.length > 0 && !(planned.length > 0 && (hasGrouped || details.length <= planned.length))) return detailSegs();
  if (planned.length > 0) {
    const recs = details.map((detail, index) => { const ep = parseRouteEndpoints(detail, index), ids = getLinkTestDetailEndpointIds(detail); return { detail, index, ep, ids, fM: resMeta(ids.fromHostId, ep.from, false), tM: resMeta(ids.toHostId, ep.to, false) }; });
    const used = new Set<number>(), multiHop0 = planned.filter((p) => p.hopIndex === 0).length;
    const epOk = (pL: string, pM: LinkTestNodeMeta | undefined, pId: number | null, dL: string, dM: LinkTestNodeMeta | undefined, dId: number | null) => pId !== null && dId !== null ? pId === dId : epLabelsMatch(pL, pM, dL, dM);
    const rendered = planned.map((seg, idx): ProbeSegment => {
      const fromMeta = seg.fromMeta || lookupMeta(inp.nodeMeta, seg.from), toMeta = seg.toMeta || lookupMeta(inp.nodeMeta, seg.to);
      const rec = recs.find((r) => !used.has(r.index) && (!seg.groupKey || !r.detail.groupKey || r.detail.groupKey === seg.groupKey) && ((seg.fromHostId === null && seg.toHostId === null) || (seg.fromHostId !== null && r.ids.fromHostId === seg.fromHostId) || (seg.toHostId !== null && r.ids.toHostId === seg.toHostId)) && (!!seg.groupKey || seg.hopIndex === null || seg.hopIndex === r.ids.hopIndex) && (!!seg.groupKey || seg.hopCount === null || seg.hopCount === r.ids.hopCount) && epOk(seg.from, fromMeta, seg.fromHostId, r.ep.from, r.fM, r.ids.fromHostId) && epOk(seg.to, toMeta, seg.toHostId, r.ep.to, r.tM, r.ids.toHostId)) ?? null;
      if (rec) used.add(rec.index);
      const d = rec?.detail || null, dOk = d && typeof d.success === "boolean" ? !!d.success : undefined, dLat = d?.success && hasLat(d) ? d.latencyMs : null, dMsg = d?.message || null;
      const hasOk = typeof seg.success === "boolean" || typeof dOk === "boolean", hasL = isNum(seg.latencyMs) || isNum(dLat), hasState = hasOk || hasL || !!seg.message || !!dMsg || seg.pending === true || d?.pending === true, isLast = idx === planned.length - 1;
      const idle = !hasState && !inp.isTesting && ((details.length > 0 && !rec) || (!inp.isSuccess && !inp.parsed.message && !isNum(inp.fallbackLatencyMs))), pending = seg.pending === true || d?.pending === true || (inp.isTesting && !hasState);
      const success = pending ? true : idle ? false : typeof dOk === "boolean" ? dOk : hasOk ? !!seg.success : hasL ? true : (!inp.isSuccess && inp.parsed.message && !isLast) ? true : inp.isSuccess;
      return { from: withMetaLabel(fromMeta, seg.from), to: withMetaLabel(toMeta, seg.to), fromHostId: seg.fromHostId, toHostId: seg.toHostId, hopIndex: seg.hopIndex, hopCount: seg.hopCount, fromMeta, toMeta, success, latencyMs: success && isNum(dLat) ? Number(dLat) : success && isNum(seg.latencyMs) ? Number(seg.latencyMs) : !inp.isTesting && inp.isSuccess && planned.length === 1 && isNum(inp.fallbackLatencyMs) ? Number(inp.fallbackLatencyMs) : null, message: idle && details.length > 0 && seg.hopIndex === 0 && multiHop0 > 1 ? "未收到探测结果" : !pending && !success ? dMsg || seg.message || (isLast ? inp.parsed.message || null : null) : null, method: d?.method || seg.method || null, pending, idle, groupKey: seg.groupKey || null, groupLabel: seg.groupLabel || null };
    });
    return details.length > 0 && used.size !== details.length && !hasGrouped ? detailSegs(false) : rendered;
  }
  const src = inp.sourceLabel || translateText("源节点"), dst = inp.targetLabel || translateText("目的节点"), fromMeta = lookupMeta(inp.nodeMeta, src), toMeta = lookupMeta(inp.nodeMeta, dst);
  return [{ from: withMetaLabel(fromMeta, src), to: withMetaLabel(toMeta, dst), fromMeta, toMeta, success: inp.isTesting ? true : inp.isSuccess, latencyMs: !inp.isTesting && inp.isSuccess && isNum(inp.fallbackLatencyMs) ? Number(inp.fallbackLatencyMs) : null, message: !inp.isTesting && !inp.isSuccess ? inp.parsed.message || null : null, method: null, pending: inp.isTesting, idle: !inp.isTesting && !inp.isSuccess && !inp.parsed.message && !isNum(inp.fallbackLatencyMs), groupKey: null, groupLabel: null }];
}
function reconstructMultiHopChains(segments: ProbeSegment[]): ReconstructedChain[] | null {
  if (segments.length < 2) return null;
  const byLabel = new Map<string, Set<number>>(), uniqId = new Map<string, number>();
  const recId = (hid: number | null | undefined, l: string) => { const id = posInt(hid), n = normEp(l); if (!id || !n) return; let s = byLabel.get(n); if (!s) byLabel.set(n, (s = new Set())); s.add(id); };
  for (const s of segments) { recId(s.fromHostId, s.from); recId(s.toHostId, s.to); }
  for (const [l, ids] of byLabel) if (ids.size === 1) uniqId.set(l, Array.from(ids)[0]);
  const resKey = (hid: number | null | undefined, l: string) => { const id = posInt(hid); if (id) return `host:${id}`; const n = normEp(l), inf = n ? uniqId.get(n) : undefined; return inf ? `host:${inf}` : n; };
  const edges: IndexedProbeEdge[] = [], out = new Map<string, IndexedProbeEdge[]>(), inDeg = new Map<string, number>(), order: string[] = [], seen = new Set<string>();
  const addNode = (k: string) => { if (!seen.has(k)) { seen.add(k); order.push(k); inDeg.set(k, 0); } };
  segments.forEach((segment, index) => {
    const fromKey = resKey(segment.fromHostId, segment.from) || normEp(segment.from);
    let toKey = resKey(segment.toHostId, segment.to) || normEp(segment.to);
    if (fromKey && toKey && fromKey === toKey && posInt(segment.fromHostId) && !posInt(segment.toHostId)) toKey = `label:${normEp(segment.to)}`;
    if (!fromKey || !toKey || fromKey === toKey) return;
    addNode(fromKey); addNode(toKey);
    const edge: IndexedProbeEdge = { index, segment, fromKey, toKey }; edges.push(edge);
    const list = out.get(fromKey); if (list) list.push(edge); else out.set(fromKey, [edge]);
    inDeg.set(toKey, (inDeg.get(toKey) || 0) + 1);
  });
  if (edges.length < 2) return null;
  const rawPaths: IndexedProbeEdge[][] = [], covered = new Set<number>(); let overflow = false;
  const dfs = (nk: string, path: IndexedProbeEdge[], vis: Set<string>) => {
    if (overflow) return;
    const next = (out.get(nk) || []).filter((e) => !vis.has(e.toKey));
    if (!next.length || path.length >= 12) { if (path.length) { if (rawPaths.length >= 64) { overflow = true; return; } rawPaths.push([...path]); path.forEach((e) => covered.add(e.index)); } return; }
    for (const e of next) { vis.add(e.toKey); path.push(e); dfs(e.toKey, path, vis); path.pop(); vis.delete(e.toKey); if (overflow) return; }
  };
  for (const src of order.filter((k) => (inDeg.get(k) || 0) === 0)) { dfs(src, [], new Set([src])); if (overflow) return null; }
  while (covered.size < edges.length && !overflow) {
    const unc = edges.filter((e) => !covered.has(e.index)).sort((a, b) => ((a.segment.hopIndex ?? Number.MAX_SAFE_INTEGER) - (b.segment.hopIndex ?? Number.MAX_SAFE_INTEGER)) || (a.index - b.index));
    if (!unc.length) break;
    const before = covered.size; dfs(unc[0].fromKey, [], new Set([unc[0].fromKey])); if (covered.size === before) break;
  }
  if (overflow || !rawPaths.some((p) => p.length >= 2)) return null;
  const groups = new Map<string, { key: string; entryEdges: IndexedProbeEdge[]; entrySet: Set<number>; restEdges: IndexedProbeEdge[] }>();
  for (const [first, ...rest] of rawPaths) {
    const key = rest.length > 0 ? `downstream:${rest.map((e) => e.index).join(">")}` : `single:${first.toKey}`;
    let g = groups.get(key); if (!g) groups.set(key, (g = { key, entryEdges: [], entrySet: new Set(), restEdges: rest }));
    if (!g.entrySet.has(first.index)) { g.entrySet.add(first.index); g.entryEdges.push(first); }
  }
  return Array.from(groups.values()).map((g) => { const es = g.entryEdges.map((e) => e.segment), rs = g.restEdges.map((e) => e.segment); return { key: g.key, entrySegments: es, restSegments: rs, convergenceLabel: es[0]?.to || rs[0]?.from || "", convergenceMeta: es.find((s) => s.toMeta)?.toMeta || rs[0]?.fromMeta }; });
}
function getInitialConvergedEntry(segments: ProbeSegment[]) {
  const first = segments.length >= 2 ? segments[0]?.to : ""; if (!first) return null;
  const entrySegments: ProbeSegment[] = [];
  for (const s of segments) { if (s.groupKey || s.to !== first || isSelfLoop(s.from, s.to)) break; entrySegments.push(s); }
  if (entrySegments.length < 2 || uniqLabels(entrySegments.map((s) => s.from)).length < 2) return null;
  const restSegments = segments.slice(entrySegments.length);
  return restSegments.some((s, i) => s.from !== (i === 0 ? first : restSegments[i - 1].to)) ? null : { entrySegments, restSegments, convergenceLabel: first, convergenceMeta: entrySegments[0]?.toMeta };
}
export function extractLinkTestFailureReason(parsed: ParsedLinkTestMessage): string {
  const seen = new Set<string>(), reasons: string[] = [];
  for (const d of parsed.details || []) {
    const raw = typeof d.message === "string" ? d.message.trim() : "";
    if (!d.pending && !d.success && raw && raw !== "未收到探测结果") { const tr = translateErrorNotificationText(raw); if (!seen.has(tr)) { seen.add(tr); reasons.push(tr); } }
  }
  return reasons.length ? reasons.join("; ") : parsed.message.trim() ? translateErrorNotificationText(parsed.message.trim()) : "";
}
export function getLinkTestTotalLatency(inp: { parsed: ParsedLinkTestMessage; fallbackLatencyMs?: number | null; isSuccess: boolean }) {
  if (isNum(inp.parsed.totalLatencyMs)) return Number(inp.parsed.totalLatencyMs);
  const adj = getMultiSourceTotal(inp.parsed.details || []);
  if (isNum(adj)) return Number(adj);
  const details = inp.parsed.details || [];
  if (details.length > 0) { const ok = details.filter((d) => d.success && hasLat(d)); return inp.isSuccess && ok.length === details.length ? ok.reduce((s, d) => s + Number(d.latencyMs || 0), 0) : null; }
  return inp.isSuccess && isNum(inp.fallbackLatencyMs) ? Number(inp.fallbackLatencyMs) : null;
}

export function LinkTestProbeView({ parsed, fallbackLatencyMs, isSuccess, isTesting, sourceLabel = translateText("入口"), targetLabel = translateText("目标"), nodeMeta, nodeTooltips, plannedSegments, ignorePlannedResultsWhenDetailsPresent = false, compactFrom = 4, roomyNodes = false, mobileStacked = true, wrapDesktopRows = true, className }: {
  parsed: ParsedLinkTestMessage; fallbackLatencyMs?: number | null; isSuccess: boolean; isTesting: boolean; sourceLabel?: string; targetLabel?: string; nodeMeta?: Record<string, LinkTestNodeMeta | undefined>; nodeTooltips?: Record<string, ReactNode>; plannedSegments?: LinkTestPlannedSegment[]; ignorePlannedResultsWhenDetailsPresent?: boolean; compactFrom?: number; roomyNodes?: boolean; mobileStacked?: boolean; wrapDesktopRows?: boolean; className?: string;
}) {
  const language = useLanguage();
  const effectivePlanned = useMemo(() => {
    if (!ignorePlannedResultsWhenDetailsPresent || (!isTesting && !(parsed.details || []).length)) return plannedSegments;
    const backedIdx = isTesting ? -1 : currentTotalBacksPlannedResult(parsed, plannedSegments || []);
    return plannedSegments?.map((s, idx) => idx === backedIdx ? s : { ...s, success: parsed.tunnelProbeTimedOut ? false : undefined, latencyMs: null, message: parsed.tunnelProbeTimedOut ? translateText("探测超时") : null, pending: false });
  }, [ignorePlannedResultsWhenDetailsPresent, isTesting, language, parsed, plannedSegments]);
  const rawSegs = useMemo(() => buildProbeSegments({ parsed, fallbackLatencyMs, isSuccess, isTesting, sourceLabel, targetLabel, nodeMeta, plannedSegments: effectivePlanned }), [effectivePlanned, fallbackLatencyMs, isSuccess, isTesting, language, nodeMeta, parsed, sourceLabel, targetLabel]);
  const cacheRef = useRef<{ key: string; segs: ProbeSegment[] } | null>(null), topoKey = useMemo(() => `${language}|${rawSegs.map(segKey).join("|")}`, [language, rawSegs]);
  useEffect(() => { if (isTesting) cacheRef.current = null; }, [isTesting]);
  const segments = useMemo(() => mergeSegsWithCache(rawSegs, !isTesting && cacheRef.current?.key === topoKey ? cacheRef.current.segs : []), [isTesting, rawSegs, topoKey]);
  useEffect(() => { if (!isTesting && topoKey && segments.length && segments.some((s) => segHasConcrete(s) && !s.pending)) cacheRef.current = { key: topoKey, segs: segments.map((s) => ({ ...s })) }; }, [isTesting, segments, topoKey]);

  const effectiveTesting = isTesting || segments.some((s) => s.pending), branchKey = segments.length > 1 ? segments[0]?.groupKey || null : null;
  const branchSegs = branchKey && segments.every((s) => s.groupKey === branchKey) ? segments : [], isBranch = branchSegs.length > 1;
  const converged = !isBranch ? getInitialConvergedEntry(segments) : null, isNonLinear = segments.some((s, i) => i > 0 && s.from !== segments[i - 1].to);
  const chains: ReconstructedChain[] | null = converged ? [{ key: "converged-entry", ...converged }] : (!isBranch && isNonLinear ? reconstructMultiHopChains(segments) : null);
  const isChain = !!chains?.length, isMultiChain = isChain && (chains.length > 1 || chains.some((c) => c.entrySegments.length > 1)), isIndep = !isBranch && !isChain && isNonLinear;
  const branchLats = branchSegs.filter((s) => s.success && isNum(s.latencyMs)).map((s) => Number(s.latencyMs));
  const branchTotal = isBranch && !effectiveTesting && branchLats.length === branchSegs.length ? Math.max(...branchLats) : null;
  const partialPaths = (isBranch || isMultiChain) && segments.some((s) => s.idle || !s.success || s.message === "未收到探测结果");
  const hasResult = effectiveTesting || segments.some(segHasConcrete), compactPath = segments.length >= compactFrom, densePath = segments.length >= 6;
  const shouldWrap = wrapDesktopRows && segments.length >= 5 && !isBranch, shouldStretch = !shouldWrap && segments.length <= Math.max(3, compactFrom);
  const desktopRows = shouldWrap ? Array.from({ length: Math.ceil(segments.length / 2) }, (_, i) => segments.slice(i * 2, i * 2 + 2)) : [segments];

  const getSegState = (seg: ProbeSegment) => {
    const testing = effectiveTesting && !!seg.pending, missing = seg.message === "未收到探测结果", idle = !testing && (!!seg.idle || missing), ok = testing || seg.success;
    const raw = testing || seg.pending ? "探测中" : missing ? "未收到结果" : idle ? "等待探测" : seg.latencyLabel ? seg.latencyLabel : ok && isNum(seg.latencyMs) ? formatMs(seg.latencyMs) : ok ? "--" : isTimeoutMsg(seg.message) ? "超时" : "失败";
    const tone = TONES[testing ? "testing" : idle ? "idle" : ok ? "ok" : "failed"];
    return { testing, idle, ok, label: testing ? <SpinLabel text={raw} /> : translateText(raw), labelText: translateText(raw), lineClass: tone.line, textClass: tone.text, badgeClass: tone.badge };
  };
  const chainSummaries = (chains || []).map((c) => {
    const eSt = c.entrySegments.map(getSegState), rSt = c.restSegments.map(getSegState), allS = [...c.entrySegments, ...c.restSegments], allSt = [...eSt, ...rSt];
    const okLat = (s: ProbeSegment, st: ReturnType<typeof getSegState>) => !st.testing && !st.idle && st.ok && isNum(s.latencyMs);
    const testing = allSt.some((s) => s.testing), allIdle = allSt.every((s) => s.idle), okE = c.entrySegments.filter((s, i) => okLat(s, eSt[i])).map((s) => Number(s.latencyMs));
    const rLat = c.restSegments.every((s, i) => okLat(s, rSt[i])) ? c.restSegments.reduce((sum, s) => sum + Number(s.latencyMs), 0) : null, latencyMs = !testing && rLat !== null && okE.length > 0 ? Math.max(...okE) + rLat : null;
    return { testing, allIdle, latencyMs, anyTimedOut: allS.some((s, i) => !allSt[i].testing && !allSt[i].idle && !allSt[i].ok && isTimeoutMsg(s.message)), failed: !testing && !allIdle && latencyMs === null && allSt.some((s) => !s.ok && !s.idle) };
  });
  const okChainLats = chainSummaries.filter((s) => s.latencyMs !== null).map((s) => Number(s.latencyMs));
  const multiFallback = !effectiveTesting && isMultiChain && !isNum(parsed.totalLatencyMs) && isSuccess && segments.every((s) => !s.idle && !s.pending) && okChainLats.length > 0 ? Math.max(...okChainLats) : null;
  const totalLatency = effectiveTesting ? null : branchTotal ?? multiFallback ?? getLinkTestTotalLatency({ parsed, fallbackLatencyMs, isSuccess });

  const renderFlag = (meta?: LinkTestNodeMeta) => {
    const cc = String(meta?.countryCode || "").trim().toUpperCase(), url = /^[A-Z]{2}$/.test(cc) ? `https://flagcdn.com/24x18/${cc.toLowerCase()}.png` : "", em = String(meta?.emoji || "").trim(), fb = countryCodeToEmoji(cc) || (/^\p{Regional_Indicator}{2}$/u.test(em) ? em : "");
    return !url ? (fb ? <span className="text-sm leading-none" aria-hidden="true">{fb}</span> : <span className="inline-block h-3.5 w-5" aria-hidden="true" />) : <><img src={url} alt={cc} loading="lazy" referrerPolicy="no-referrer" className="h-3.5 w-5 rounded-[2px] object-cover" onError={(e) => { e.currentTarget.style.display = "none"; const sib = e.currentTarget.nextElementSibling as HTMLElement | null; if (sib) sib.style.display = "inline"; }} /><span className="hidden text-sm leading-none" aria-hidden="true">{fb}</span></>;
  };
  const wrapTip = (card: ReactNode, tip: ReactNode) => tip ? <Tooltip><TooltipTrigger asChild>{card}</TooltipTrigger><TooltipContent collisionPadding={12} className="max-w-[320px] p-3 text-xs">{tip}</TooltipContent></Tooltip> : card;
  const nodeView = (label: string, segMeta?: LinkTestNodeMeta) => { const meta = segMeta || lookupMeta(nodeMeta, label), region = String(meta?.region || "").trim(), addr = String(meta?.address || "").trim(); return { meta, region, title: [label, addr, region].filter(Boolean).join(" / ") || label, tip: lookupTooltip(nodeTooltips, label, meta) }; };
  const renderNode = (label: string, segMeta?: LinkTestNodeMeta, opts?: { wide?: boolean; centered?: boolean }) => {
    const { meta, region, title, tip } = nodeView(label, segMeta), wide = opts?.wide === true, centered = opts?.centered === true;
    const wCls = wide ? (roomyNodes ? "max-w-[228px]" : "max-w-[208px]") : centered ? (roomyNodes ? "max-w-[168px]" : "max-w-[144px]") : shouldStretch ? (segments.length >= 3 ? "max-w-[104px]" : segments.length >= 2 ? "max-w-[144px]" : roomyNodes ? "max-w-[176px]" : "max-w-[128px]") : roomyNodes ? (shouldWrap || densePath ? "max-w-[128px]" : compactPath ? "max-w-[160px]" : "max-w-[176px]") : (densePath ? "max-w-[88px]" : compactPath ? "max-w-[104px]" : "max-w-[128px]");
    const maxLen = wide ? (roomyNodes ? 28 : 24) : centered ? (roomyNodes ? 18 : 14) : shouldStretch ? (segments.length >= 3 ? 11 : segments.length >= 2 ? 14 : roomyNodes ? 18 : 14) : (shouldWrap ? 15 : roomyNodes ? 18 : 14);
    const card = <div className={cn("relative z-10 rounded-[6px] border border-border bg-card px-3 py-2 text-center text-[13px] font-[450]", wCls, tip && "cursor-help focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50")} tabIndex={tip ? 0 : undefined}><span className="block truncate" title={title}>{shortNodeLabel(label, maxLen)}</span></div>;
    return <div className={cn("flex shrink-0 flex-col items-center gap-1", centered && "pb-6")}><div className="flex h-5 items-center justify-center text-[11px] font-[450] leading-5 text-muted-foreground" title={region || undefined}>{renderFlag(meta)}</div>{wrapTip(card, tip)}</div>;
  };
  const renderMobileNode = (label: string, segMeta?: LinkTestNodeMeta) => { const { meta, title, tip } = nodeView(label, segMeta); return wrapTip(<div className={cn("mx-auto flex w-full max-w-[18rem] items-center justify-center gap-2 rounded-[6px] border border-border bg-card px-3 py-2 text-[13px] font-[450]", tip && "cursor-help focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50")} title={title} tabIndex={tip ? 0 : undefined}><span className="flex h-4 w-6 shrink-0 items-center justify-center">{renderFlag(meta)}</span><span className="min-w-0 truncate">{shortNodeLabel(label, 22)}</span></div>, tip); };
  const renderDesktopConn = (seg: ProbeSegment, key: string, wCls = "min-w-[88px] flex-1", showLabel = true, centered = false, pill = true) => { const { testing, ok, label, labelText, lineClass, textClass, badgeClass } = getSegState(seg); return <div key={key} className={cn("relative h-px bg-border", centered ? "self-center" : "mt-[45px]", wCls)}><div className={cn("absolute inset-x-0 top-0 h-px", lineClass, testing && "animate-pulse")} />{showLabel && <span className={cn(pill ? "absolute left-1/2 top-[-2rem] max-w-[8rem] -translate-x-1/2 truncate rounded-full border bg-card px-2 py-0.5 text-center font-mono text-[11px] font-normal leading-tight tabular-nums" : "absolute left-1/2 top-[-2.05rem] max-w-[18rem] -translate-x-1/2 whitespace-normal text-center font-mono text-[11px] font-normal leading-tight tabular-nums", pill ? badgeClass : textClass)} title={pill ? (labelText || undefined) : undefined}>{label || (pill ? "\u00a0" : ok ? "--" : translateText("失败"))}</span>}</div>; };
  const renderMobileConn = (seg: ProbeSegment, key: string, showLabel = true, hCls = "h-12") => { const { testing, ok, label, lineClass, badgeClass } = getSegState(seg); return <div key={key} className={cn("relative mx-auto flex max-w-[18rem] items-center justify-center", hCls)}><div className={cn("absolute bottom-1 top-1 w-px", lineClass, testing && "animate-pulse")} />{showLabel && <span className={cn("relative max-w-[16rem] whitespace-normal rounded-full border bg-card px-2 py-0.5 text-center font-mono text-[11px] font-normal leading-tight tabular-nums", badgeClass)}>{label || (ok ? "--" : translateText("失败"))}</span>}</div>; };
  const renderBranchLine = (seg: ProbeSegment, i: number, mobile = false) => <div key={`${mobile ? "mobile" : "desktop"}-branch-${seg.from}-${seg.to}-${i}`} className={cn(mobile ? "space-y-2" : "flex min-w-[22rem] items-start justify-center px-2 py-3")}>{mobile ? renderMobileNode(seg.from, seg.fromMeta) : renderNode(seg.from, seg.fromMeta)}{mobile ? renderMobileConn(seg, `mobile-branch-line-${i}`, true, "h-10") : renderDesktopConn(seg, `desktop-branch-line-${i}`, "min-w-[80px] flex-1", true, false, false)}{mobile ? renderMobileNode(seg.to, seg.toMeta) : renderNode(seg.to, seg.toMeta)}</div>;
  const renderMobileLinear = (lin: ProbeSegment[], pfx: string, first = true) => <div className="space-y-0">{lin.map((s, i) => <div key={`${pfx}-${s.from}-${s.to}-${i}`}>{first && i === 0 ? renderMobileNode(s.from, s.fromMeta) : null}{renderMobileConn(s, `${pfx}-line-${i}`)}{renderMobileNode(s.to, s.toMeta || lin[i + 1]?.fromMeta)}</div>)}</div>;
  const renderEntryGroup = (entries: ProbeSegment[], mobile = false) => <div className={cn("relative z-10 rounded-[6px] border border-border bg-card text-[13px] font-[450]", mobile ? "mx-auto w-full max-w-[18rem] px-3 py-2" : "flex min-h-[72px] min-w-[208px] max-w-[264px] flex-col justify-center self-center px-3 py-2")} title={entries.map((s) => s.from).join(" / ")}><div className="max-h-[12rem] space-y-1 overflow-y-auto pr-1">{entries.map((s, i) => { const { ok, label, textClass } = getSegState(s); return <div key={`entry-group-${s.from}-${s.to}-${i}`} className={cn("flex min-w-0 items-center justify-between gap-2 rounded-sm px-1 py-0.5 leading-tight", textClass)} title={s.message ? `${s.from} · ${translateText(s.message)}` : s.from}><span className="flex min-w-0 items-center gap-1.5"><span className="flex h-3.5 w-5 shrink-0 items-center justify-center">{renderFlag(s.fromMeta)}</span><span className="min-w-0 truncate">{shortNodeLabel(s.from, 18)}</span></span><span className="shrink-0 font-mono text-[11px] font-normal tabular-nums">{label || (ok ? "--" : translateText("失败"))}</span></div>; })}</div></div>;
  const renderChainRow = (c: ReconstructedChain, ci: number, mobile = false) => {
    const { entrySegments: es, restSegments: rs, convergenceLabel: conv, convergenceMeta: cMeta } = c;
    if (es.length >= 2) {
      const sts = es.map(getSegState), conn: ProbeSegment = { ...es[0], from: translateText("入口组"), to: conv, toMeta: cMeta, success: sts.some((s) => s.ok), latencyMs: null, message: null, method: null, pending: sts.some((s) => s.testing), idle: sts.every((s) => s.idle), groupKey: null, groupLabel: null, latencyLabel: null }, wide = rs.length <= 1;
      return mobile ? <div className="space-y-0">{renderEntryGroup(es, true)}{renderMobileConn(conn, `mobile-chain-${ci}-entry-group-line`, false)}{renderMobileNode(conv, cMeta)}{rs.length > 0 && renderMobileLinear(rs, `mobile-chain-${ci}-rest`, false)}</div>
        : <div className="mx-auto flex min-w-full w-max items-center justify-center px-2 py-4">{renderEntryGroup(es)}{renderDesktopConn(conn, `chain-${ci}-entry-group-line`, "w-[88px] shrink-0 flex-none", false, true)}{renderNode(conv, cMeta, { wide, centered: true })}{rs.map((s, i) => <div key={`chain-${ci}-rest-${s.from}-${s.to}-${i}`} className="contents">{renderDesktopConn(s, `chain-${ci}-rest-line-${i}`, i === 0 ? "w-[88px] shrink-0 flex-none" : "min-w-[80px] flex-1", true, true)}{renderNode(s.to, s.toMeta || rs[i + 1]?.fromMeta, { wide, centered: true })}</div>)}</div>;
    }
    const lin = [es[0], ...rs], wide = lin.length <= 2;
    return mobile ? renderMobileLinear(lin, `mobile-chain-${ci}-linear`, true) : <div className="mx-auto flex min-w-full w-max items-center justify-center px-2 py-4">{lin.map((s, i) => <div key={`chain-${ci}-linear-${s.from}-${s.to}-${i}`} className="contents">{i === 0 ? renderNode(s.from, s.fromMeta, { wide, centered: true }) : null}{renderDesktopConn(s, `chain-${ci}-linear-line-${i}`, wide ? "min-w-[88px] flex-1" : "w-[72px] shrink-0 flex-none", true, true)}{renderNode(s.to, s.toMeta || lin[i + 1]?.fromMeta, { wide, centered: true })}</div>)}</div>;
  };
  const renderChainView = (mobile = false) => {
    if (!chains?.length) return null;
    const hideDesk = mobileStacked ? "hidden sm:block" : "";
    if (chains.length === 1) return mobile ? <div className="py-2 sm:hidden">{renderChainRow(chains[0], 0, true)}</div> : <div className={cn("min-w-0 max-w-full overflow-x-auto overscroll-x-contain pb-1", hideDesk)}><div data-topology-chain="0">{renderChainRow(chains[0], 0, false)}</div></div>;
    return <div className={cn("space-y-3", mobile ? "py-2 sm:hidden" : hideDesk)}>{chains.map((chain, i) => {
      const sum = chainSummaries[i], tk = sum?.testing ? "testing" : sum?.allIdle ? "idle" : sum?.latencyMs !== null ? "ok" : sum?.failed ? "failed" : "idle";
      const badge = sum?.testing ? <SpinLabel text="探测中" /> : sum?.latencyMs !== null ? formatMs(sum.latencyMs) : sum?.allIdle ? translateText("等待探测") : sum?.anyTimedOut ? translateText("超时") : sum?.failed ? translateText("失败") : "--";
      return <div key={`${mobile ? "mobile" : "desktop"}-chain-${chain.key}-${i}`} data-topology-chain={mobile ? undefined : i} className="rounded-[6px] border border-border bg-secondary/40 px-3 py-2.5">{sum && <div className="flex items-center justify-between gap-2 pb-1 text-xs"><span className="font-mono text-[11px] uppercase tracking-[0.06em] text-muted-foreground">{translateText("路径 {0}", [i + 1])}</span><span className={cn("rounded-full border bg-card px-2 py-0.5 font-mono text-[11px] font-normal leading-tight tabular-nums", TONES[tk].badge)}>{badge}</span></div>}<div className={mobile ? "pt-1" : "min-w-0 max-w-full overflow-x-auto overscroll-x-contain pb-1"}>{renderChainRow(chain, i, mobile)}</div></div>;
    })}</div>;
  };

  const deskConnW = shouldWrap ? "w-[42px] shrink-0 flex-none" : shouldStretch ? (compactPath ? "min-w-[32px] flex-1" : "min-w-[40px] flex-1") : densePath ? "w-[42px] shrink-0 flex-none" : compactPath ? "w-[56px] shrink-0 flex-none" : "min-w-[96px] flex-1";
  const branchItems = isIndep ? segments : branchSegs, branchHeading = isIndep ? translateText("分段探测") : (branchSegs[0]?.groupLabel || translateText("同级出口"));
  const failureReasons = useMemo(() => {
    if (effectiveTesting || !hasResult) return [];
    const seen = new Set<string>(), out: string[] = [];
    for (const seg of segments) {
      const raw = typeof seg.message === "string" ? seg.message.trim() : "";
      if (!seg.pending && !seg.idle && !seg.success && raw && raw !== "未收到探测结果") { const tr = translateErrorNotificationText(raw), txt = segments.length > 1 ? `${seg.from} -> ${seg.to}: ${tr}` : tr; if (!seen.has(txt)) { seen.add(txt); out.push(txt); } }
    }
    if (!out.length && !isSuccess) { const fb = extractLinkTestFailureReason(parsed); if (fb) out.push(fb); }
    return out;
  }, [effectiveTesting, hasResult, isSuccess, language, parsed, segments]);

  return (
    <div className={cn("min-w-0 space-y-3", className)}>
      {mobileStacked && (isChain ? renderChainView(true) : isBranch || isIndep ? <div className="space-y-3 py-2 sm:hidden"><div className="text-center text-xs font-medium text-muted-foreground">{branchHeading}</div>{branchItems.map((s, i) => renderBranchLine(s, i, true))}</div> : <div className="py-2 sm:hidden">{renderMobileLinear(segments, "mobile", true)}</div>)}
      {isChain ? renderChainView(false) : isBranch || isIndep ? (
        <div className={cn("min-w-0 max-w-full overflow-x-auto overscroll-x-contain pb-1", mobileStacked && "hidden sm:block")}><div className="mx-auto w-full max-w-[36rem] py-3"><div className="mb-1 text-center text-xs font-medium text-muted-foreground">{branchHeading}</div><div className="space-y-0">{branchItems.map((s, i) => renderBranchLine(s, i))}</div></div></div>
      ) : (
        <div className={cn("min-w-0 max-w-full overflow-x-auto overscroll-x-contain pb-1", mobileStacked && "hidden sm:block")}><div className={cn(shouldWrap && "space-y-0")}>{desktopRows.map((row, ri) => (
          <div key={`desktop-row-wrap-${ri}`}>
            <div className={cn("flex items-start px-2", shouldWrap ? "mx-auto w-max justify-center py-5" : shouldStretch || !compactPath ? "min-w-full justify-center py-8" : "w-max justify-start py-8")}>
              {row.map((seg, i) => <div key={`${seg.from}-${seg.to}-${ri}-${i}`} className="contents">{i === 0 ? renderNode(seg.from, seg.fromMeta) : null}{renderDesktopConn(seg, `desktop-row-${ri}-line-${i}`, deskConnW, true, false, false)}{renderNode(seg.to, seg.toMeta)}</div>)}
            </div>
            {shouldWrap && desktopRows[ri + 1] && <div className="mx-auto -my-2 flex w-full max-w-[32rem] flex-col items-center px-6" aria-hidden="true"><div className="h-4 w-px bg-border" /><div className="flex w-full items-center"><div className="h-px flex-1 bg-border" /><span className="h-2.5 w-2.5 rounded-full border border-border bg-card" /><div className="h-px flex-1 bg-border" /></div><div className="h-4 w-px bg-border" /></div>}
          </div>
        ))}</div></div>
      )}
      {!segments.length && !hasResult && <div className="rounded-[6px] border border-dashed border-border px-3 py-4 text-center text-sm text-muted-foreground">{translateText("尚未运行探测")}</div>}
      {failureReasons.length > 0 && <div role="alert" className="rounded-[6px] border border-destructive/30 bg-destructive/5 px-3 py-2 text-xs leading-5 text-destructive">{failureReasons.map((r, i) => <p key={i} className="break-words">{r}</p>)}</div>}
      <div className="flex items-center justify-between border-t border-border pt-3 text-sm">
        <span className="text-muted-foreground">{partialPaths && totalLatency !== null ? translateText("可用路径最大延迟") : isBranch || isMultiChain ? translateText("最大延迟") : translateText("合计")}</span>
        <span className={cn("font-mono text-sm font-[450] tabular-nums", totalLatency !== null ? "text-[var(--ink-terminal)]" : "text-muted-foreground")}>{effectiveTesting ? translateText("探测中") : !hasResult ? translateText("等待探测") : parsed.tunnelProbeTimedOut && totalLatency === null ? translateText("超时") : formatMs(totalLatency)}</span>
      </div>
    </div>
  );
}

export function LinkTestLatencySummary({ parsed, fallbackLatencyMs, isSuccess, isTesting }: { parsed: ParsedLinkTestMessage; fallbackLatencyMs?: number | null; isSuccess: boolean; isTesting: boolean }) {
  if (isTesting || hasPendingLinkTestDetails(parsed)) return <span className="text-sm font-semibold tabular-nums">{translateText("正在测试中")}</span>;
  const visible = (parsed.details || []).filter((d) => d.pending || d.success || d.message || hasLat(d)), okDetails = visible.filter((d) => d.success && hasLat(d));
  if (visible.length > 0) {
    const totalLatency = getLinkTestTotalLatency({ parsed, fallbackLatencyMs, isSuccess }), totalLabel = parsed.kind === "tunnel-load-balance-summary" ? translateText("最大延迟") : translateText("总延迟");
    if (visible.length === 1 && okDetails.length === 1) return <span className="text-sm font-semibold">{LatVal(visible[0].latencyMs)}</span>;
    return <div className="flex min-w-0 flex-1 flex-col items-end gap-1 text-right text-sm font-semibold"><div className="flex max-w-full flex-col items-end gap-1">{visible.map((d, i) => <div key={`${d.hopLabel || d.routeLabel || i}`} className={cn("flex max-w-full flex-wrap items-center justify-end gap-x-1.5 gap-y-0.5 break-words", !d.success && "text-destructive")}><span className="min-w-0 break-words">{formatLinkTestRoute(d)}</span>{d.pending ? <span className="font-normal text-primary">{translateText("探测中")}</span> : d.success && hasLat(d) ? LatVal(d.latencyMs) : <><span>{translateText("失败")}</span>{d.message && <span className="font-normal">: {translateErrorNotificationText(d.message)}</span>}</>}</div>)}</div>{totalLatency !== null && <span className="inline-flex max-w-full flex-wrap items-center justify-end gap-x-1.5 gap-y-0.5"><span>{totalLabel}</span>{LatVal(totalLatency)}</span>}</div>;
  }
  if (isSuccess && fallbackLatencyMs != null) return <span className="text-sm font-semibold">{LatVal(fallbackLatencyMs)}</span>;
  if (!isSuccess && parsed.message) return <span className="min-w-0 flex-1 break-words text-right text-sm font-medium text-destructive">{translateErrorNotificationText(parsed.message)}</span>;
  return fallbackLatencyMs != null ? <span className="text-sm font-semibold">{LatVal(fallbackLatencyMs)}</span> : <span className="text-sm font-semibold tabular-nums">--</span>;
}
