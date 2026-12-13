import { normalizeLinkProbeMethod, type LinkProbeMethod } from "../shared/latencyProbe";

export type TunnelHopLatencyMode = "sum" | "max" | "multi-source";
export const PROBE_TIMEOUT_MESSAGE = "探测超时：未在截止时间内收到 Agent 结果";
export function parseJsonObject(v: unknown): any {
  if (typeof v !== "string" || !v.trim().startsWith("{")) return {};
  try { const p = JSON.parse(v); return p && typeof p === "object" && !Array.isArray(p) ? p : {}; } catch { return {}; }
}
export const isProbeRowPending = (row: { status?: unknown } | null | undefined) => row?.status === "pending" || row?.status === "running";
export const isProbeRowSettled = (row: { batchSettled?: unknown } | null | undefined) => { const v = row?.batchSettled; return v === true || Number(v) === 1 || String(v || "").trim().toLowerCase() === "true"; };
export const probeRowOutcomeMessage = (row: { status?: unknown; message?: unknown; requestMessage?: unknown }): string | null =>
  isProbeRowPending(row) ? null : row.status === "timeout" ? PROBE_TIMEOUT_MESSAGE : row.message === row.requestMessage ? null : typeof row.message === "string" ? row.message : null;
export const tunnelProbeMethod = (_tunnel: any): LinkProbeMethod => "ping_tcp";
export const cleanTunnelSeriesKey = (v: unknown, fb = "") => (String(v || fb).trim().toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "") || fb).slice(0, 64);
export const cleanTunnelSeriesLabel = (v: unknown, fb: string) => (String(v || fb).trim().replace(/[\r\n\t]+/g, " ").replace(/\s{2,}/g, " ") || fb).slice(0, 96);
export function aggregateManualTunnelProbes(details: any[]) {
  const paths = new Map<string, any[]>();
  for (const d of details) for (const k of d.pathKeys || []) (paths.get(k) || (paths.set(k, []), paths.get(k)!)).push(d);
  const ok = Array.from(paths.values()).filter((rows) => rows.length > 0 && rows.every((r) => r.success));
  return { success: ok.length > 0, latencyMs: ok.length ? Math.max(...ok.map((rows) => rows.reduce((s, r) => s + Number(r.latencyMs || 0), 0))) : null, available: ok.length, total: paths.size };
}
export const resolveSegmentProbeMethod = (reqMethod: unknown, fb: LinkProbeMethod = "tcp"): LinkProbeMethod => reqMethod ? normalizeLinkProbeMethod(reqMethod) : fb;
export const structuredLinkTestMessage = (i: { kind: string; message: string; details?: any[]; totalLatencyMs?: number | null; groupId?: number | null; tunnelId?: number | null; tunnelProbeTimedOut?: boolean }) =>
  JSON.stringify({ kind: i.kind, ...(i.groupId ? { groupId: i.groupId } : {}), ...(i.tunnelId ? { tunnelId: i.tunnelId } : {}), ...(i.tunnelProbeTimedOut ? { tunnelProbeTimedOut: true } : {}), generatedAt: new Date().toISOString(), message: i.message, details: i.details || [], totalLatencyMs: i.totalLatencyMs ?? null });
export const tunnelHopLatencyMode = (meta: any): TunnelHopLatencyMode => { const v = String(meta?.latencyMode || ""); return v === "max" || v === "multi-source" ? v : "sum"; };
export function tunnelHopModeText(mode: TunnelHopLatencyMode) {
  if (mode === "max") return { kind: "tunnel-load-balance-summary", label: "多出口负载探测", successPrefix: "多出口负载探测成功", failurePrefix: "多出口负载探测失败", totalLabel: "最大延迟", seriesLabel: "最大延迟" };
  if (mode === "multi-source") return { kind: "tunnel-entry-group-summary", label: "多入口隧道探测", successPrefix: "多入口隧道探测成功", failurePrefix: "多入口隧道探测失败", totalLabel: "总延迟", seriesLabel: "总延迟" };
  return { kind: "tunnel-hop-summary", label: "多级隧道逐跳测试", successPrefix: "多级隧道逐跳测试成功", failurePrefix: "多级隧道逐跳测试失败", totalLabel: undefined, seriesLabel: "总延迟" };
}
