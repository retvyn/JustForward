import { hostPolicyBool } from "../shared/hostTrafficPolicy";

export function planTunnelTrafficParticipation(tunnel: any, hops: any[], exits: any[], entryIds: number[], excluded: ReadonlySet<number>) {
  const next = { ...tunnel };
  let nextHops = hops.map((h) => ({ ...h })), promotedExit: any = null;
  const entryHostIds = entryIds.filter((id) => !excluded.has(id));
  let nextExits = exits.map((n) => ({ ...n, isEnabled: hostPolicyBool(n.isEnabled ?? true) && !excluded.has(Number(n.hostId)) }));
  if (!entryHostIds.length) next.isEnabled = false;
  if (excluded.has(Number(next.entryHostId)) && entryHostIds.length) {
    next.entryHostId = entryHostIds[0];
    if (nextHops.length) nextHops[0].hostId = next.entryHostId;
  }
  if (excluded.has(Number(next.exitHostId))) {
    promotedExit = nextExits.filter((n) => hostPolicyBool(n.isEnabled)).sort((a, b) => Number(a.seq) - Number(b.seq))[0] || null;
    if (!promotedExit) next.isEnabled = false;
    else {
      Object.assign(next, { exitHostId: promotedExit.hostId, listenPort: promotedExit.listenPort, mimicPort: promotedExit.mimicPort, connectHost: promotedExit.connectHost || null });
      nextExits = nextExits.filter((n) => Number(n.id) !== Number(promotedExit.id));
      if (nextHops.length >= 2) Object.assign(nextHops[nextHops.length - 1], { hostId: next.exitHostId, listenPort: next.listenPort, mimicPort: next.mimicPort, connectHost: next.connectHost });
    }
  }
  const transit = nextHops.slice(1, -1);
  if (String(tunnel.relayMode) === "failover") {
    nextHops = nextHops.filter((h, i) => i === 0 || i === nextHops.length - 1 || !excluded.has(Number(h.hostId)));
    if (transit.length && nextHops.length === 2) next.isEnabled = false;
  } else if (transit.some((h) => excluded.has(Number(h.hostId)))) next.isEnabled = false;
  return { tunnel: next, hops: nextHops, exits: nextExits, entryHostIds, promotedExit };
}

export const groupRuleTrafficBlocked = (rule: any, excluded: ReadonlySet<number>, chainHostIds: number[] = [], groupMode?: string) =>
  String(groupMode || "").trim().toLowerCase() !== "port"
  && Number(rule.forwardGroupId) > 0 && !hostPolicyBool(rule.isForwardGroupTemplate) && (excluded.has(Number(rule.hostId)) || chainHostIds.some((id) => excluded.has(id)));
