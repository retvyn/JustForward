import { normalizeForwardRuleProtocol, type ForwardRuleProtocol } from "../shared/forwardTypes";
import { pruneMapEntries, setBoundedMapValue } from "./boundedCache";

export const HOST_OCCUPIED_PORTS_TTL_MS = 15 * 60_000;
export const MAX_HOST_OCCUPIED_PORTS_PER_PROTOCOL = 8_192;
const MAX_TRACKED_HOSTS = 5_000, MAX_RAW_INPUT_SCAN = 65_536, PRUNE_INTERVAL_MS = 60_000;
export type HostOccupiedPortsInput = { tcp?: unknown; udp?: unknown };
export type HostOccupiedPortsSnapshot = { tcp: number[]; udp: number[]; updatedAt: number };
type Stored = { tcp: number[]; udp: number[]; tcpSet: Set<number>; udpSet: Set<number>; updatedAt: number };

const snapshots = new Map<number, Stored>();
let lastPrunedAt = 0;
const normHostId = (v: unknown) => { const id = Number(v); return Number.isSafeInteger(id) && id > 0 ? id : 0; };
const normPort = (v: unknown): number => {
  if (typeof v === "number") return Number.isInteger(v) && v >= 1 && v <= 65_535 ? v : 0;
  if (typeof v === "string") { const t = v.trim(); if (!/^\d+$/.test(t)) return 0; const n = Number(t); return Number.isInteger(n) && n >= 1 && n <= 65_535 ? n : 0; }
  return 0;
};
const isPlainObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
export function sanitizeOccupiedPortList(raw: unknown, maxPorts = MAX_HOST_OCCUPIED_PORTS_PER_PROTOCOL): number[] {
  if (!Array.isArray(raw) || !raw.length) return [];
  const cap = Math.max(0, Math.floor(Number(maxPorts) || 0)); if (!cap) return [];
  const lim = Math.min(raw.length, MAX_RAW_INPUT_SCAN), uniq = new Set<number>();
  for (let i = 0; i < lim; i += 1) { const p = normPort(raw[i]); if (p > 0) uniq.add(p); }
  return uniq.size ? Array.from(uniq).sort((a, b) => a - b).slice(0, cap) : [];
}
export const normalizeOccupiedPortProtocol = (protocol: unknown): ForwardRuleProtocol => normalizeForwardRuleProtocol(protocol, "both");
export const pruneHostOccupiedPorts = (now = Date.now(), ttlMs = HOST_OCCUPIED_PORTS_TTL_MS): number =>
  pruneMapEntries(snapshots, (e) => now - e.updatedAt >= Math.max(1, Number(ttlMs) || HOST_OCCUPIED_PORTS_TTL_MS));
function getFreshEntry(hostIdVal: unknown, now = Date.now(), ttlMs = HOST_OCCUPIED_PORTS_TTL_MS): Stored | null {
  const id = normHostId(hostIdVal), e = id ? snapshots.get(id) : undefined; if (!e) return null;
  if (now - e.updatedAt >= Math.max(1, Number(ttlMs) || HOST_OCCUPIED_PORTS_TTL_MS)) { snapshots.delete(id); return null; }
  return e;
}
export function updateHostOccupiedPorts(hostIdVal: unknown, raw: unknown, now = Date.now()): HostOccupiedPortsSnapshot | null {
  const id = normHostId(hostIdVal); if (!id || !isPlainObject(raw)) return null;
  if (now - lastPrunedAt >= PRUNE_INTERVAL_MS) { pruneHostOccupiedPorts(now); lastPrunedAt = now; }
  const tcp = sanitizeOccupiedPortList(raw.tcp), udp = sanitizeOccupiedPortList(raw.udp);
  setBoundedMapValue(snapshots, id, { tcp, udp, tcpSet: new Set(tcp), udpSet: new Set(udp), updatedAt: now }, MAX_TRACKED_HOSTS);
  return { tcp: [...tcp], udp: [...udp], updatedAt: now };
}
export const getHostOccupiedPortsSnapshot = (id: unknown, now = Date.now(), ttlMs = HOST_OCCUPIED_PORTS_TTL_MS): HostOccupiedPortsSnapshot | null => { const e = getFreshEntry(id, now, ttlMs); return e ? { tcp: [...e.tcp], udp: [...e.udp], updatedAt: e.updatedAt } : null; };
export function getHostExternallyOccupiedPorts(id: unknown, protocol?: unknown, now = Date.now(), ttlMs = HOST_OCCUPIED_PORTS_TTL_MS): Set<number> {
  const e = getFreshEntry(id, now, ttlMs); if (!e) return new Set();
  const n = normalizeOccupiedPortProtocol(protocol); return n === "tcp" ? new Set(e.tcp) : n === "udp" ? new Set(e.udp) : new Set([...e.tcp, ...e.udp]);
}
export function isHostPortExternallyOccupied(id: unknown, portVal: unknown, protocol?: unknown, now = Date.now(), ttlMs = HOST_OCCUPIED_PORTS_TTL_MS): boolean {
  const port = normPort(portVal), e = port ? getFreshEntry(id, now, ttlMs) : null; if (!e) return false;
  const n = normalizeOccupiedPortProtocol(protocol); return n === "tcp" ? e.tcpSet.has(port) : n === "udp" ? e.udpSet.has(port) : e.tcpSet.has(port) || e.udpSet.has(port);
}
export const clearHostOccupiedPorts = (idVal: unknown): boolean => { const id = normHostId(idVal); return id ? snapshots.delete(id) : false; };
export function clearAllHostOccupiedPorts(): void { snapshots.clear(); lastPrunedAt = 0; }
export const resetHostOccupiedPortsForTest = clearAllHostOccupiedPorts;
