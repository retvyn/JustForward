import { isIP } from "node:net";

export type ResolvedTargetIpCacheEntry = {
  raw: string;
  ip: string;
};

function normalizeDnsName(value: unknown): string {
  return String(value || "").trim().replace(/\.$/, "").toLowerCase();
}

export function selectResolvedTargetIp(
  raw: string,
  resolved: string | readonly string[],
  cached?: ResolvedTargetIpCacheEntry,
): string {
  const target = String(raw || "").trim();
  const candidates = (Array.isArray(resolved) ? resolved : [resolved])
    .map((item) => String(item || "").trim())
    .filter((item) => isIP(item) !== 0);

  const cachedIp = String(cached?.ip || "").trim();
  const cachedMatchesHost = Boolean(
    cachedIp
    && isIP(cachedIp)
    && normalizeDnsName(cached?.raw) === normalizeDnsName(target),
  );

  // Keep the previously selected IP sticky while it remains present in the
  // current DNS answer set, preventing 60s round-robin / CDN flapping from
  // tearing down live GOST/Realm/Socat/iptables forwarding sessions.
  if (cachedMatchesHost && candidates.includes(cachedIp)) {
    return cachedIp;
  }

  if (candidates.length > 0) return candidates[0];
  if (cachedMatchesHost) return cachedIp;

  return target;
}
