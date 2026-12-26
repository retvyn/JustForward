import { t } from "@/i18n";
import { forwardGroupRouteMembers } from "@shared/forwardGroup";

export type RuleBatchHost = { id: number; name: string; address: string };
type Ctx = { hostById: ReadonlyMap<number, any>; tunnelById: ReadonlyMap<number, any>; forwardGroupById: ReadonlyMap<number, any> };

export function getRuleBatchEntryHosts(rule: any, ctx: Ctx): RuleBatchHost[] {
  const result = new Map<number, RuleBatchHost>();
  const addHost = (val: unknown, nested?: any) => {
    const id = Number(val); if (!Number.isInteger(id) || id <= 0) return;
    const h = ctx.hostById.get(id) || (Number(nested?.id) === id ? nested : null);
    if (!h && result.has(id)) return;
    result.set(id, { id, name: String(h?.name || t("主机 #{0}", [id])), address: String(h?.entryIp || (h?.ddnsEnabled && h?.ddnsDomain) || h?.ipv4 || h?.ip || h?.ipv6 || "") });
  };
  const entryGrp = (r: any) => (Number(r?.entryGroupId) > 0 ? ctx.forwardGroupById.get(Number(r.entryGroupId)) || r.entryGroup : null);
  const tunHost = (tun: any, id: number) => (Number(tun?.entryHost?.id) === id ? tun.entryHost : tun?.hopHosts?.find((h: any) => Number(h.id) === id));
  const addEntryGrp = (g: any, tun?: any) => { for (const m of forwardGroupRouteMembers(g)) if (m.memberType !== "tunnel") addHost(m.hostId, m.host || tunHost(tun, Number(m.hostId))); };
  const addTun = (tun: any) => { const eg = entryGrp(tun); if (eg) return addEntryGrp(eg, tun); const id = Number(tun?.entryHostId || tun?.hopHostIds?.[0]); addHost(id, tunHost(tun, id)); };
  const g = ctx.forwardGroupById.get(Number(rule?.forwardGroupId));
  if (g) {
    const eg = entryGrp(g);
    if (eg) addEntryGrp(eg);
    else for (const m of g.groupMode === "chain" ? forwardGroupRouteMembers(g).slice(0, 1) : forwardGroupRouteMembers(g)) Number(m.tunnelId) > 0 ? addTun(ctx.tunnelById.get(Number(m.tunnelId)) || m.tunnel) : addHost(m.hostId, m.host);
  } else if (Number(rule?.tunnelId) > 0) { const tun = ctx.tunnelById.get(Number(rule.tunnelId)); tun ? addTun(tun) : addHost(rule.hostId); }
  else addHost(rule?.hostId, rule?.host);
  return [...result.values()];
}
export const matchesRuleBatchHost = (hosts: readonly RuleBatchHost[], hostId: string) => hostId === "all" || hosts.some((h) => h.id === Number(hostId));
export const ruleBatchHostLabel = (h: RuleBatchHost) => (h.address ? `${h.name} · ${h.address}` : h.name);
export function ruleBatchHostOptions(index: ReadonlyMap<number, readonly RuleBatchHost[]>): RuleBatchHost[] {
  const map = new Map<number, RuleBatchHost>();
  for (const list of index.values()) for (const h of list) map.set(h.id, h);
  return [...map.values()].sort((a, b) => a.name.localeCompare(b.name) || a.id - b.id);
}
