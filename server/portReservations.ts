import { normalizeForwardRuleProtocol, type ForwardRuleProtocol } from "../shared/forwardTypes";
import { registerDatabaseCloseHook } from "./dbRuntime";

type Entry = { token: symbol; protocol: ForwardRuleProtocol };
type PortUsageCheck = (port: number) => Promise<boolean>;
export type HostPortReservation = { hostId: number; port: number; protocol: ForwardRuleProtocol; release: () => void };
const reservations = new Map<number, Map<number, Entry[]>>(), normId = (v: unknown) => { const n = Number(v); return Number.isInteger(n) && n > 0 ? n : 0; };
const normPort = (v: unknown) => { const p = Number(v); return Number.isInteger(p) && p >= 1 && p <= 65535 ? p : 0; };
export const protocolsOverlap = (a: ForwardRuleProtocol, b: ForwardRuleProtocol) => a === "both" || b === "both" || a === b;
export function reservedHostPorts(hostIdVal: unknown, protocolVal: unknown) {
  const proto = normalizeForwardRuleProtocol(protocolVal, "both"), hm = reservations.get(normId(hostIdVal)), ports: number[] = [];
  if (hm) for (const [port, entries] of hm) if (entries.some((e) => protocolsOverlap(e.protocol, proto))) ports.push(port);
  return ports;
}
export function tryReserveHostPort(hostIdVal: unknown, portVal: unknown, protocolVal: unknown): HostPortReservation | null {
  const hostId = normId(hostIdVal), port = normPort(portVal), protocol = normalizeForwardRuleProtocol(protocolVal, "both");
  if (!hostId || !port) return null;
  const hm = reservations.get(hostId) || (reservations.set(hostId, new Map()), reservations.get(hostId)!), entries = hm.get(port) || [];
  if (entries.some((e) => protocolsOverlap(e.protocol, protocol))) return null;
  const token = Symbol(`h:${hostId}:p:${port}:${protocol}`); entries.push({ token, protocol }); hm.set(port, entries);
  let released = false;
  return { hostId, port, protocol, release: () => { if (released) return; released = true; const curHost = reservations.get(hostId), curEntries = curHost?.get(port); if (!curHost || !curEntries) return; const rem = curEntries.filter((e) => e.token !== token); if (rem.length) curHost.set(port, rem); else curHost.delete(port); if (!curHost.size) reservations.delete(hostId); } };
}
export async function reserveSpecificHostPort(o: { hostId: number; port: number; protocol: unknown; isUsed?: PortUsageCheck }): Promise<HostPortReservation | null> {
  const res = tryReserveHostPort(o.hostId, o.port, o.protocol); if (!res) return null;
  try { if (o.isUsed && await o.isUsed(res.port)) { res.release(); return null; } return res; } catch (err) { res.release(); throw err; }
}
export async function reserveAvailableHostPort(o: { hostId: number; protocol: unknown; findPort: (reservedPorts: number[]) => Promise<number | null>; isUsed?: PortUsageCheck; maxAttempts?: number }): Promise<HostPortReservation | null> {
  for (let i = 0, max = Math.max(1, Math.min(256, Number(o.maxAttempts) || 64)); i < max; i++) {
    const port = await o.findPort(reservedHostPorts(o.hostId, o.protocol)); if (!port) return null; const res = tryReserveHostPort(o.hostId, port, o.protocol); if (!res) continue;
    try { if (o.isUsed && await o.isUsed(port)) { res.release(); continue; } } catch (err) { res.release(); throw err; }
    return res;
  }
  return null;
}
export const releaseHostPortReservations = (items: Iterable<HostPortReservation>) => { for (const r of items) r.release(); };
export const clearAllHostPortReservations = () => { reservations.clear(); }, clearHostPortReservationsForTest = clearAllHostPortReservations;
registerDatabaseCloseHook(clearAllHostPortReservations);
export type PortPolicySource = { portRangeStart?: number | null; portRangeEnd?: number | null; portAllowlist?: string | null; portRanges?: Array<{ start: number; end: number }> | null };
export type PortPolicy = { rangeStart: number | null; rangeEnd: number | null; allowlist: number[]; ranges?: Array<{ start: number; end: number }>; denyAll?: boolean };
type PortInterval = { start: number; end: number };
const normalizedPolicies = new WeakSet<PortPolicy>(), markNorm = (p: PortPolicy) => (normalizedPolicies.add(p), p), optPort = (v: unknown) => (v == null || v === "" ? null : normPort(v) || null);
function normIntervals(intervals: PortInterval[]) {
  const sorted = intervals.flatMap((r) => { if (!Number.isFinite(r.start) || !Number.isFinite(r.end)) return []; const start = Math.max(1, Math.ceil(r.start)), end = Math.min(65535, Math.floor(r.end)); return start <= end ? [{ start, end }] : []; }).sort((a, b) => a.start - b.start || a.end - b.end);
  const out: PortInterval[] = [];
  for (const r of sorted) { const prev = out.at(-1); if (prev && r.start <= prev.end + 1) prev.end = Math.max(prev.end, r.end); else out.push({ ...r }); }
  return out;
}
const policyIntervals = (p: PortPolicy) => (p.denyAll ? [] : normIntervals([...(p.rangeStart !== null && p.rangeEnd !== null ? [{ start: p.rangeStart, end: p.rangeEnd }] : []), ...(p.ranges || []), ...p.allowlist.map((port) => ({ start: port, end: port }))]));
function intersect(l: PortInterval[], r: PortInterval[]) { const out: PortInterval[] = []; for (let i = 0, j = 0; i < l.length && j < r.length; ) { const start = Math.max(l[i].start, r[j].start), end = Math.min(l[i].end, r[j].end); if (start <= end) out.push({ start, end }); if (l[i].end < r[j].end) i++; else j++; } return out; }
function binSearch<T>(items: T[], cmp: (item: T) => number) { for (let lo = 0, hi = items.length - 1; lo <= hi; ) { const m = (lo + hi) >>> 1, d = cmp(items[m]); if (d === 0) return true; if (d < 0) lo = m + 1; else hi = m - 1; } return false; }
export const parsePortAllowlist = (v: unknown) => { const t = String(v || "").trim(); return !t ? [] : [...new Set(t.split(",").map((s) => normPort(s.trim())).filter(Boolean))].sort((a, b) => a - b); };
export const normalizePortAllowlist = (v: unknown) => parsePortAllowlist(v).join(",");
export function normalizePortRange(start: number | null | undefined, end: number | null | undefined) {
  if ((start != null) !== (end != null)) throw new Error("请同时填写端口范围的起始和结束值，或同时留空");
  if (start == null || end == null) return { portRangeStart: null, portRangeEnd: null };
  const s = normPort(start), e = normPort(end);
  if (!s || !e) throw new Error("端口范围必须在 1-65535 之间");
  if (s > e) throw new Error("端口范围起始值不能大于结束值");
  return { portRangeStart: s, portRangeEnd: e };
}
export function portPolicyFrom(source: PortPolicySource | null | undefined): PortPolicy {
  const rs = optPort(source?.portRangeStart), re = optPort(source?.portRangeEnd), ok = rs !== null && re !== null && rs <= re;
  const ranges = normIntervals((source?.portRanges || []).flatMap((r) => { const s = optPort(r?.start), e = optPort(r?.end); return s !== null && e !== null && s <= e ? [{ start: s, end: e }] : []; }));
  return markNorm({ rangeStart: ok ? rs : null, rangeEnd: ok ? re : null, allowlist: parsePortAllowlist(source?.portAllowlist), ...(ranges.length ? { ranges } : {}) });
}
export function combineHostPortPolicyWithRange(hostSource: PortPolicySource | null | undefined, preferredStart?: unknown, preferredEnd?: unknown) {
  const hp = portPolicyFrom(hostSource), s = optPort(preferredStart), e = optPort(preferredEnd);
  return s === null || e === null || s > e || (hp.rangeStart === s && hp.rangeEnd === e) ? hp : combinePortPolicies(hp, portPolicyFrom({ portRangeStart: s, portRangeEnd: e }));
}
export const portPolicyHasRestriction = (p: PortPolicy) => !!p.denyAll || (p.rangeStart !== null && p.rangeEnd !== null) || (p.ranges?.length || 0) > 0 || p.allowlist.length > 0;
export function isPortAllowedByPolicy(port: number, policy: PortPolicy) {
  if (!normPort(port) || policy.denyAll) return false;
  if (!portPolicyHasRestriction(policy)) return true;
  if (policy.rangeStart !== null && policy.rangeEnd !== null && port >= policy.rangeStart && port <= policy.rangeEnd) return true;
  return normalizedPolicies.has(policy) ? binSearch(policy.ranges || [], (r) => (port < r.start ? 1 : port > r.end ? -1 : 0)) || binSearch(policy.allowlist, (v) => v - port) : (policy.ranges || []).some((r) => port >= r.start && port <= r.end) || policy.allowlist.includes(port);
}
export const describePortPolicy = (p: PortPolicy) => p.denyAll ? "无可用端口" : ([p.rangeStart !== null && p.rangeEnd !== null ? `${p.rangeStart}-${p.rangeEnd}` : "", p.ranges?.length ? p.ranges.map((r) => `${r.start}-${r.end}`).join(",") : "", p.allowlist.length ? p.allowlist.join(",") : ""].filter(Boolean).join(" + ") || "不限制");
export const portPolicyErrorMessage = (policy: PortPolicy, label = "端口") => `${label}必须在允许范围内：${describePortPolicy(policy)}`;
export function combinePortPolicies(...policies: PortPolicy[]) {
  const restricted = policies.filter(portPolicyHasRestriction); if (!restricted.length) return portPolicyFrom(null);
  let allowed = policyIntervals(restricted[0]); for (let i = 1; i < restricted.length && allowed.length; i++) allowed = intersect(allowed, policyIntervals(restricted[i]));
  if (!allowed.length) return markNorm({ rangeStart: null, rangeEnd: null, allowlist: [], denyAll: true });
  let bestIdx = 0; for (let i = 1; i < allowed.length; i++) if (allowed[i].end - allowed[i].start > allowed[bestIdx].end - allowed[bestIdx].start) bestIdx = i;
  const best = allowed[bestIdx], hasRange = best.end > best.start, rem = allowed.filter((_, i) => !hasRange || i !== bestIdx), extra = rem.filter((r) => r.start !== r.end);
  return markNorm({ rangeStart: hasRange ? best.start : null, rangeEnd: hasRange ? best.end : null, allowlist: rem.filter((r) => r.start === r.end).map((r) => r.start), ...(extra.length ? { ranges: extra } : {}) });
}
export function pickAvailablePort(policy: PortPolicy, usedPorts: Set<number>, defaults: { start: number; end: number }, options?: { sequential?: boolean }) {
  const seq = options?.sequential !== false, cands: number[] = [], seen = new Set<number>(), add = (p: number) => { if (!usedPorts.has(p) && !seen.has(p)) { seen.add(p); cands.push(p); } };
  if (portPolicyHasRestriction(policy)) {
    for (const r of [...(policy.rangeStart !== null && policy.rangeEnd !== null ? [{ start: policy.rangeStart, end: policy.rangeEnd }] : []), ...(policy.ranges || [])]) for (let p = r.start; p <= r.end; p++) add(p);
    for (const p of policy.allowlist) add(p);
  } else {
    const start = Math.max(1, Math.min(65535, defaults.start)), end = Math.max(start, Math.min(65535, defaults.end)), range = end - start + 1;
    if (seq) { for (let p = start; p <= end; p++) if (!usedPorts.has(p)) return p; return null; }
    if (range <= 10_000) for (let p = start; p <= end; p++) add(p);
    else { const off = Math.floor(Math.random() * range); for (let i = 0; i < range; i++) { const p = start + ((off + i) % range); if (!usedPorts.has(p)) return p; } return null; }
  }
  return !cands.length ? null : seq ? (cands.sort((a, b) => a - b), cands[0]) : cands[Math.floor(Math.random() * cands.length)];
}
