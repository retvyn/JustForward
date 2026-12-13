import { createHash } from "node:crypto";
import { exitGroupUsesMultipleExits, normalizeExitGroupStrategy } from "../shared/exitStrategy";
import { normalizeTunnelRelayMode } from "../shared/tunnelRelay";
import { isReverseTunnel } from "../shared/tunnelDirection";

const text = (v: unknown) => String(v ?? "").trim().toLowerCase();
const digest = (prefix: string, parts: unknown[]) => `${prefix}:${createHash("sha256").update(JSON.stringify(parts)).digest("hex").slice(0, 24)}`;

export function tunnelProbeTopologyKey(tunnel: any, hops: any[] = [], exitNodes: any[] = []) {
  const exitStrategy = normalizeExitGroupStrategy(tunnel?.loadBalanceStrategy);
  const hopParts = [...(hops || [])].sort((a, b) => Number(a?.seq || 0) - Number(b?.seq || 0))
    .map((h) => [Number(h?.seq || 0), Number(h?.hostId || 0), Number(h?.listenPort || 0), Number(h?.mimicPort || 0), text(h?.connectHost), h?.isEnabled !== false]);
  const exitParts = (exitGroupUsesMultipleExits(exitStrategy) ? [...(exitNodes || [])] : []).filter((n) => n?.isEnabled !== false)
    .sort((a, b) => Number(a?.seq || 0) - Number(b?.seq || 0))
    .map((n) => [Number(n?.seq || 0), Number(n?.hostId || 0), Number(n?.listenPort || 0), Number(n?.mimicPort || 0), text(n?.connectHost)]);
  return digest(`tunnel:${Number(tunnel?.id || 0)}`, [
    tunnel?.isEnabled !== false, text(tunnel?.mode), normalizeTunnelRelayMode(tunnel?.relayMode), text(tunnel?.protocolVersion),
    text(tunnel?.networkType) === "private" ? "private" : "public", Number(tunnel?.entryHostId || 0), Number(tunnel?.exitHostId || 0),
    Number(tunnel?.entryGroupId || 0), Number(tunnel?.exitGroupId || 0), Number(tunnel?.listenPort || 0), Number(tunnel?.mimicPort || 0),
    !!tunnel?.loadBalanceEnabled, exitStrategy, hopParts, exitParts,
    ...(isReverseTunnel(tunnel) ? ["reverse", text(tunnel.reverseConnectHost), Number(tunnel.reverseListenPort), tunnel.secret] : []),
  ]);
}

export function forwardGroupProbeTopologyKey(groupId: number, probes: any[] = []) {
  const parts = [...(probes || [])]
    .sort((a, b) => Number(a?.hopIndex || 0) - Number(b?.hopIndex || 0) || Number(a?.fromHostId || 0) - Number(b?.fromHostId || 0))
    .map((p) => [Number(p?.fromHostId || 0), Number(p?.hopIndex || 0), Number(p?.hopCount || 0), text(p?.targetIp), Number(p?.targetPort || 0), text(p?.method)]);
  return digest(`forward-group:${Number(groupId || 0)}`, parts);
}
