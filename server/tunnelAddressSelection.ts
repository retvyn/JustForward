const INVALID_PLACEHOLDER_ADDRESSES = new Set(["", "unknown", "0.0.0.0", "::", "[::]", "[::0]", "::0"]);

function normalizeAddress(value: unknown) {
  const trimmed = String(value ?? "").trim();
  return !trimmed || INVALID_PLACEHOLDER_ADDRESSES.has(trimmed.toLowerCase()) ? "" : trimmed;
}

export function defaultTunnelHostAddress(host: any) {
  for (const c of [host?.entryIp, host?.preferredIpv4, host?.ipv4, host?.preferredIpv6, host?.ipv6, host?.ip, host?.tunnelEntryIp]) {
    const n = normalizeAddress(c);
    if (n) return n;
  }
  return "";
}

function selectWithFallback(configuredVal: unknown, host: any, tunnel?: any) {
  return normalizeAddress(configuredVal) || (String(tunnel?.networkType || "").toLowerCase() === "private" ? normalizeAddress(host?.tunnelEntryIp) : "") || defaultTunnelHostAddress(host);
}

export const selectTunnelDialAddress = (tunnel: any, exitHost: any) => selectWithFallback(tunnel?.connectHost, exitHost, tunnel);
export const selectTunnelHopDialAddress = (hop: any, hopHost: any, tunnel?: any) => selectWithFallback(hop?.connectHost, hopHost, tunnel);
export const selectEntryGroupTunnelTestAddress = (tunnel: any, nextHop: any, nextHost: any) =>
  nextHop ? selectTunnelHopDialAddress(nextHop, nextHost, tunnel) || selectTunnelDialAddress(tunnel, nextHost) : selectTunnelDialAddress(tunnel, nextHost);
