export const MAX_FORWARD_GROUP_MEMBERS = 20;

export function forwardGroupRouteMembers(group: any): any[] {
  const activeId = Number(group?.activeMemberId || 0), mode = String(group?.groupMode || "failover");
  return [...(group?.members || [])]
    .filter((m: any) => ![false, 0, "0", "false"].includes(m.isEnabled))
    .sort((a: any, b: any) => {
      if (mode !== "chain" && activeId > 0) { const d = Number(Number(b.id) === activeId) - Number(Number(a.id) === activeId); if (d) return d; }
      if (mode !== "chain" && !activeId) { const d = Number(b.host?.isOnline === true) - Number(a.host?.isOnline === true); if (d) return d; }
      return Number(a.priority || 0) - Number(b.priority || 0) || Number(a.id || 0) - Number(b.id || 0);
    });
}

export function forwardGroupSelfTestSource(test: { requestMessage?: unknown; hostId?: unknown; batchId?: unknown } | null | undefined) {
  if (String(test?.batchId || "").startsWith("pe-")) return null;
  try {
    const req = JSON.parse(String(test?.requestMessage || "")), hostId = Number(test?.hostId || 0);
    if (req?.kind !== "forward-group" || !Number.isInteger(hostId) || hostId <= 0) return null;
    return { hostId, label: String(req.sourceLabel || `主机 #${hostId}`), targetLabel: String(req.targetLabel || "") };
  } catch { return null; }
}
