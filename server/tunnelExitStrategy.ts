import { normalizeExitGroupStrategy } from "@shared/exitStrategy";

export type ExitGroupTunnelMember = { hostId?: number | null; connectHost?: string | null; priority?: number | null; isEnabled?: boolean | number | string | null };
export type TunnelExitEndpointSnapshot = { hostId?: number | null; listenPort?: number | null; mimicPort?: number | null; connectHost?: string | null };
export type PlannedTunnelExitEndpoint = { hostId: number; listenPort: number; mimicPort: number; connectHost: string | null };

function memberEnabled(value: unknown) {
  if (value === undefined || value === null || value === "") return true;
  if (value === false || value === 0) return false;
  if (typeof value === "string") { const n = value.trim().toLowerCase(); if (n === "0" || n === "false") return false; }
  return true;
}

export function planExitGroupTunnelEndpoints(members: ExitGroupTunnelMember[], existingEndpoints: TunnelExitEndpointSnapshot[]): PlannedTunnelExitEndpoint[] {
  const existingByHost = new Map<number, TunnelExitEndpointSnapshot>();
  for (const ep of existingEndpoints) { const id = Number(ep?.hostId || 0); if (id > 0 && !existingByHost.has(id)) existingByHost.set(id, ep); }
  const seen = new Set<number>();
  return [...members].sort((a, b) => Number(a.priority || 0) - Number(b.priority || 0)).filter((m) => memberEnabled(m.isEnabled))
    .map((m) => ({ ...m, hostId: Number(m.hostId || 0) }))
    .filter((m) => m.hostId > 0 && !seen.has(m.hostId) && (seen.add(m.hostId), true))
    .map((m) => {
      const ex = existingByHost.get(m.hostId);
      return { hostId: m.hostId, listenPort: Number(ex?.listenPort || 0), mimicPort: Number(ex?.mimicPort || 0), connectHost: String(m.connectHost || "").trim() || null };
    });
}

export const justForwardExitStrategy = (value: unknown) => { const s = normalizeExitGroupStrategy(value); return s === "none" ? "round_robin" : s; };
export const shouldUseFastTunnelFailover = (exitCandidateCount: number, relayFailover = false) => relayFailover || Number(exitCandidateCount) > 1;
export function gostExitSelector(value: unknown) {
  const s = normalizeExitGroupStrategy(value);
  return { strategy: s === "fallback" ? "fifo" : s === "random" ? "random" : s === "ip_hash" ? "hash" : "round", maxFails: s === "fallback" ? 2 : 3, failTimeout: s === "fallback" ? "5s" : "15s" };
}
