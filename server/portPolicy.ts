export type PortPolicySource = { portRangeStart?: number | null; portRangeEnd?: number | null; portAllowlist?: string | null; portRanges?: Array<{ start: number; end: number }> | null };
export type PortPolicy = { rangeStart: number | null; rangeEnd: number | null; allowlist: number[]; ranges?: Array<{ start: number; end: number }>; denyAll?: boolean };
type PortInterval = { start: number; end: number };

const normalizedPolicies = new WeakSet<PortPolicy>();
const markNorm = (p: PortPolicy) => { normalizedPolicies.add(p); return p; };
const optionalPort = (v: unknown) => { if (v == null || v === "") return null; const p = Number(v); return Number.isInteger(p) && p >= 1 && p <= 65535 ? p : null; };
function normalizeIntervals(intervals: PortInterval[]) {
  const sorted = intervals.flatMap((r) => { if (!Number.isFinite(r.start) || !Number.isFinite(r.end)) return []; const start = Math.max(1, Math.ceil(r.start)), end = Math.min(65535, Math.floor(r.end)); return start <= end ? [{ start, end }] : []; }).sort((a, b) => a.start - b.start || a.end - b.end);
  const out: PortInterval[] = [];
  for (const r of sorted) { const prev = out[out.length - 1]; if (prev && r.start <= prev.end + 1) prev.end = Math.max(prev.end, r.end); else out.push({ ...r }); }
  return out;
}
const policyIntervals = (p: PortPolicy) => p.denyAll ? [] : normalizeIntervals([...(p.rangeStart !== null && p.rangeEnd !== null ? [{ start: p.rangeStart, end: p.rangeEnd }] : []), ...(p.ranges || []), ...p.allowlist.map((port) => ({ start: port, end: port }))]);
function intersectIntervals(l: PortInterval[], r: PortInterval[]) {
  const out: PortInterval[] = [];
  for (let i = 0, j = 0; i < l.length && j < r.length; ) { const start = Math.max(l[i].start, r[j].start), end = Math.min(l[i].end, r[j].end); if (start <= end) out.push({ start, end }); if (l[i].end < r[j].end) i += 1; else j += 1; }
  return out;
}
function binarySearch<T>(items: T[], cmp: (item: T) => number) {
  for (let lo = 0, hi = items.length - 1; lo <= hi; ) { const mid = (lo + hi) >>> 1, d = cmp(items[mid]); if (d === 0) return true; if (d < 0) lo = mid + 1; else hi = mid - 1; }
  return false;
}
export function parsePortAllowlist(value: unknown) {
  const text = String(value || "").trim();
  return !text ? [] : Array.from(new Set(text.split(",").map((s) => Number(String(s).trim())).filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535))).sort((a, b) => a - b);
}
export const normalizePortAllowlist = (value: unknown) => parsePortAllowlist(value).join(",");
export function normalizePortRange(start: number | null | undefined, end: number | null | undefined): { portRangeStart: number | null; portRangeEnd: number | null } {
  if ((start != null) !== (end != null)) throw new Error("请同时填写端口范围的起始和结束值，或同时留空");
  if (start == null || end == null) return { portRangeStart: null, portRangeEnd: null };
  const s = Number(start), e = Number(end);
  if (!Number.isInteger(s) || !Number.isInteger(e) || s < 1 || s > 65535 || e < 1 || e > 65535) throw new Error("端口范围必须在 1-65535 之间");
  if (s > e) throw new Error("端口范围起始值不能大于结束值");
  return { portRangeStart: s, portRangeEnd: e };
}
export function portPolicyFrom(source: PortPolicySource | null | undefined): PortPolicy {
  const rs = optionalPort(source?.portRangeStart), re = optionalPort(source?.portRangeEnd), ok = rs !== null && re !== null && rs <= re;
  const ranges = normalizeIntervals((source?.portRanges || []).flatMap((r) => { const s = optionalPort(r?.start), e = optionalPort(r?.end); return s !== null && e !== null && s <= e ? [{ start: s, end: e }] : []; }));
  return markNorm({ rangeStart: ok ? rs : null, rangeEnd: ok ? re : null, allowlist: parsePortAllowlist(source?.portAllowlist), ...(ranges.length ? { ranges } : {}) });
}
export function combineHostPortPolicyWithRange(hostSource: PortPolicySource | null | undefined, preferredStart?: unknown, preferredEnd?: unknown) {
  const hp = portPolicyFrom(hostSource), s = optionalPort(preferredStart), e = optionalPort(preferredEnd);
  return s === null || e === null || s > e || (hp.rangeStart === s && hp.rangeEnd === e) ? hp : combinePortPolicies(hp, portPolicyFrom({ portRangeStart: s, portRangeEnd: e }));
}
export const portPolicyHasRestriction = (p: PortPolicy) => !!p.denyAll || (p.rangeStart !== null && p.rangeEnd !== null) || (p.ranges?.length || 0) > 0 || p.allowlist.length > 0;
export function isPortAllowedByPolicy(port: number, policy: PortPolicy) {
  if (!Number.isInteger(port) || port < 1 || port > 65535 || policy.denyAll) return false;
  if (!portPolicyHasRestriction(policy)) return true;
  if (policy.rangeStart !== null && policy.rangeEnd !== null && port >= policy.rangeStart && port <= policy.rangeEnd) return true;
  if (normalizedPolicies.has(policy)) return binarySearch(policy.ranges || [], (r) => (port < r.start ? 1 : port > r.end ? -1 : 0)) || binarySearch(policy.allowlist, (v) => v - port);
  return (policy.ranges || []).some((r) => port >= r.start && port <= r.end) || policy.allowlist.includes(port);
}
export function describePortPolicy(p: PortPolicy) {
  if (p.denyAll) return "无可用端口";
  const parts = [p.rangeStart !== null && p.rangeEnd !== null ? `${p.rangeStart}-${p.rangeEnd}` : "", p.ranges?.length ? p.ranges.map((r) => `${r.start}-${r.end}`).join(",") : "", p.allowlist.length ? p.allowlist.join(",") : ""].filter(Boolean);
  return parts.length ? parts.join(" + ") : "不限制";
}
export const portPolicyErrorMessage = (policy: PortPolicy, label = "端口") => `${label}必须在允许范围内：${describePortPolicy(policy)}`;
export function combinePortPolicies(...policies: PortPolicy[]) {
  const restricted = policies.filter(portPolicyHasRestriction); if (!restricted.length) return portPolicyFrom(null);
  let allowed = policyIntervals(restricted[0]);
  for (let i = 1; i < restricted.length && allowed.length; i += 1) allowed = intersectIntervals(allowed, policyIntervals(restricted[i]));
  if (!allowed.length) return markNorm({ rangeStart: null, rangeEnd: null, allowlist: [], denyAll: true });
  let bestIdx = 0; for (let i = 1; i < allowed.length; i += 1) if (allowed[i].end - allowed[i].start > allowed[bestIdx].end - allowed[bestIdx].start) bestIdx = i;
  const best = allowed[bestIdx], hasRange = best.end > best.start, rem = allowed.filter((_, i) => !hasRange || i !== bestIdx), extra = rem.filter((r) => r.start !== r.end);
  return markNorm({ rangeStart: hasRange ? best.start : null, rangeEnd: hasRange ? best.end : null, allowlist: rem.filter((r) => r.start === r.end).map((r) => r.start), ...(extra.length ? { ranges: extra } : {}) });
}
export function pickAvailablePort(policy: PortPolicy, usedPorts: Set<number>, defaults: { start: number; end: number }, options?: { sequential?: boolean }) {
  const seq = options?.sequential !== false, candidates: number[] = [], seen = new Set<number>();
  const add = (p: number) => { if (!usedPorts.has(p) && !seen.has(p)) { seen.add(p); candidates.push(p); } };
  if (portPolicyHasRestriction(policy)) {
    for (const r of [...(policy.rangeStart !== null && policy.rangeEnd !== null ? [{ start: policy.rangeStart, end: policy.rangeEnd }] : []), ...(policy.ranges || [])]) for (let p = r.start; p <= r.end; p++) add(p);
    for (const p of policy.allowlist) add(p);
  } else {
    const start = Math.max(1, Math.min(65535, defaults.start)), end = Math.max(start, Math.min(65535, defaults.end)), range = end - start + 1;
    if (seq) { for (let p = start; p <= end; p++) if (!usedPorts.has(p)) return p; return null; }
    if (range <= 10_000) { for (let p = start; p <= end; p++) add(p); } else {
      const off = Math.floor(Math.random() * range);
      for (let i = 0; i < range; i += 1) { const p = start + ((off + i) % range); if (!usedPorts.has(p)) return p; }
      return null;
    }
  }
  if (!candidates.length) return null;
  if (seq) { candidates.sort((a, b) => a - b); return candidates[0]; }
  return candidates[Math.floor(Math.random() * candidates.length)];
}
