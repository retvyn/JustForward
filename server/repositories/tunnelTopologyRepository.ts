import { and, asc, eq, inArray } from "drizzle-orm";
import { forwardRules, forwardRuleTunnelExits, type InsertForwardRuleTunnelExit, type InsertTunnelExitNode, tunnelExitNodes, tunnelHops, tunnels } from "../../drizzle/schema";
import { executeRaw, getDatabaseKind, getDb, nowDate, withDatabaseTransaction } from "../dbRuntime";
import { quoteIdentifier as q } from "../dbCompat";
import { releaseHostPortReservations, type HostPortReservation } from "../portReservations";
import { getHostById } from "./hostRepository";
import { getForwardRulesByTunnel } from "./forwardRuleRepository";
import { chunkedQuery, nowSec, rowBool as dbBool, touchTopology, uniquePositiveIds } from "./repositoryUtils";
import { mapWithConcurrency } from "../asyncPool";
import { withKeyedTaskLock } from "../keyedTaskLock";
import { normalizeExitGroupStrategy } from "../../shared/exitStrategy";
import { planExitGroupTunnelEndpoints, type ExitGroupTunnelMember } from "../tunnelExitStrategy";
import { getTunnelById, reserveTunnelExitPort, tunnelRuleNeedsExitPort, updateTunnel, usesSharedGostTunnelListener, usesSharedTunnelPrimaryListener } from "./tunnelRepository";

const isActiveGost = (r: any, defOn = false) => !!r && !dbBool(r.pendingDelete) && !dbBool(r.isForwardGroupTemplate) && dbBool(r.isEnabled, defOn) && String(r.forwardType || "").trim().toLowerCase() === "gost";
const byIdAsc = async (tbl: any, fk: any, ord: any, id: number) => { const db = await getDb(); return db ? db.select().from(tbl).where(eq(fk, id)).orderBy(asc(ord)) : []; };
const byIdsAsc = async (tbl: any, fk: any, ord: any, ids: number[]) => {
  const u = uniquePositiveIds(ids).sort((a, b) => a - b), db = u.length ? await getDb() : null;
  return db ? chunkedQuery(u, (c) => db.select().from(tbl).where(inArray(fk, c)).orderBy(asc(fk), asc(ord)), 400) : [];
};
export const getTunnelHops = (tunnelId: number) => byIdAsc(tunnelHops, tunnelHops.tunnelId, tunnelHops.seq, tunnelId);
export const getTunnelHopsByTunnelIds = (tunnelIds: number[]) => byIdsAsc(tunnelHops, tunnelHops.tunnelId, tunnelHops.seq, tunnelIds);
export const getTunnelExitNodes = (tunnelId: number) => byIdAsc(tunnelExitNodes, tunnelExitNodes.tunnelId, tunnelExitNodes.seq, tunnelId);
export const getTunnelExitNodesByTunnelIds = (tunnelIds: number[]) => byIdsAsc(tunnelExitNodes, tunnelExitNodes.tunnelId, tunnelExitNodes.seq, tunnelIds);
export const getForwardRuleTunnelExits = (ruleId: number) => byIdAsc(forwardRuleTunnelExits, forwardRuleTunnelExits.ruleId, forwardRuleTunnelExits.exitSeq, ruleId);
export const getForwardRuleTunnelExitsByRuleIds = (ruleIds: number[]) => byIdsAsc(forwardRuleTunnelExits, forwardRuleTunnelExits.ruleId, forwardRuleTunnelExits.exitSeq, ruleIds);
export async function replaceTunnelExitNodes(tunnelId: number, nodes: Array<Omit<InsertTunnelExitNode, "id" | "tunnelId" | "createdAt" | "updatedAt">>) {
  return withDatabaseTransaction(async () => {
    const db = await getDb(); if (!db) return;
    await db.delete(tunnelExitNodes).where(eq(tunnelExitNodes.tunnelId, tunnelId));
    for (const n of nodes) await db.insert(tunnelExitNodes).values({ tunnelId, seq: Number(n.seq), hostId: Number(n.hostId), listenPort: Number(n.listenPort), mimicPort: Number((n as any).mimicPort || 0), connectHost: n.connectHost ?? null, isEnabled: dbBool(n.isEnabled, true) } as any);
    touchTopology();
  });
}
export async function syncTunnelExitGroupEndpoints(tunnelInput: any, members: ExitGroupTunnelMember[], strategyInput: unknown) {
  const tunnelId = Number(tunnelInput?.id || 0);
  if (tunnelId <= 0) return { tunnel: tunnelInput, changed: false, previousHostIds: [], nextHostIds: [] };
  return withKeyedTaskLock(`tunnel:${tunnelId}`, async () => {
    const cur = await getTunnelById(tunnelId) as any, db = cur ? await getDb() : null;
    if (!cur || !db) return { tunnel: cur || tunnelInput, changed: false, previousHostIds: [], nextHostIds: [] };
    const [existingNodes, existingHops] = await Promise.all([getTunnelExitNodes(tunnelId), getTunnelHops(tunnelId)]);
    const mappedRules = String(cur.mode || "").toLowerCase() === "justforward" ? [] : await db.select().from(forwardRules).where(and(eq(forwardRules.tunnelId, tunnelId), eq(forwardRules.pendingDelete, false)));
    const existingMaps = await getForwardRuleTunnelExitsByRuleIds((mappedRules as any[]).map((r) => Number(r.id || 0)));
    const rulePortsByHost = new Map<number, Map<number, number>>();
    for (const r of mappedRules as any[]) {
      const m = new Map<number, number>();
      if (Number(cur.exitHostId || 0) > 0 && Number(r.tunnelExitPort || 0) > 0) m.set(Number(cur.exitHostId), Number(r.tunnelExitPort));
      rulePortsByHost.set(Number(r.id), m);
    }
    for (const m of existingMaps as any[]) {
      const rid = Number(m.ruleId || 0), hid = Number(m.exitHostId || 0), p = Number(m.tunnelExitPort || 0);
      if (rid <= 0 || hid <= 0 || p <= 0) continue;
      let mp = rulePortsByHost.get(rid); if (!mp) rulePortsByHost.set(rid, (mp = new Map()));
      if (!mp.has(hid)) mp.set(hid, p);
    }
    const existingEps = [{ hostId: Number(cur.exitHostId || 0), listenPort: Number(cur.listenPort || 0), mimicPort: Number(cur.mimicPort || 0), connectHost: String(cur.connectHost || "").trim() || null }, ...(existingNodes as any[])];
    const planned = planExitGroupTunnelEndpoints(members, existingEps);
    if (!planned.length) throw new Error("Enabled exit group must contain at least one enabled host");
    const held: HostPortReservation[] = [];
    const activeIds = (mappedRules as any[]).filter((r) => isActiveGost(r)).map((r) => Number(r.id || 0)).filter((id) => id > 0).sort((a, b) => a - b);
    const primaryRuleId = usesSharedTunnelPrimaryListener(cur) ? (activeIds[0] || 0) : 0;
    const shareRuleIds = primaryRuleId > 0 ? [primaryRuleId] : [], curPrimaryHost = Number(cur.exitHostId || 0);
    try {
      for (const [idx, ep] of planned.entries()) {
        const host = await getHostById(ep.hostId) as any;
        if (!host) throw new Error(`Exit Agent ${ep.hostId} does not exist`);
        const ex = (existingNodes as any[]).find((n) => Number(n?.hostId || 0) === Number(ep.hostId)), port = Number(ep.listenPort || 0);
        const pRef = port > 0 ? { tunnelId, port, kind: "primary" as const, resourceId: tunnelId } : undefined;
        const eRef = ex && Number(ex.id || 0) > 0 && port > 0 ? { tunnelId, port, kind: "extra" as const, resourceId: Number(ex.id) } : undefined;
        const res = await reserveTunnelExitPort({
          hostId: ep.hostId, preferredStart: host.portRangeStart, preferredEnd: host.portRangeEnd, currentPort: ep.listenPort,
          excludeRuleIds: shareRuleIds, allowSameTunnelListener: idx === 0,
          sameTunnelResource: idx === 0 ? (eRef ?? pRef) : (ep.hostId === curPrimaryHost ? pRef : eRef), excludeTunnelId: tunnelId, protocol: "both",
        });
        if (!res) throw new Error(`Exit Agent ${host.name || ep.hostId} has no available tunnel port`);
        held.push(res); ep.listenPort = res.port;
      }
      const primary = planned[0], nextNodes = planned.slice(1).map((e, i) => ({ seq: i + 1, hostId: e.hostId, listenPort: e.listenPort, mimicPort: e.mimicPort, connectHost: e.connectHost, isEnabled: true }));
      const strategy = normalizeExitGroupStrategy(strategyInput), primaryHost = await getHostById(primary.hostId) as any, priv = String(primaryHost?.tunnelEntryIp || "").trim();
      const prevHosts = existingEps.map((e) => Number(e.hostId || 0)).filter((id) => id > 0), nextHosts = planned.map((e) => e.hostId);
      const epsChanged = JSON.stringify(existingEps.map((e) => ({ hostId: Number(e.hostId || 0), listenPort: Number(e.listenPort || 0), mimicPort: Number(e.mimicPort || 0), connectHost: String(e.connectHost || "").trim() || null }))) !== JSON.stringify(planned);
      const lbChanged = dbBool(cur.loadBalanceEnabled) !== (nextNodes.length > 0), changed = epsChanged || String(cur.loadBalanceStrategy || "") !== strategy || lbChanged;
      const patch = { exitHostId: primary.hostId, listenPort: primary.listenPort, mimicPort: primary.mimicPort, connectHost: primary.connectHost, networkType: primary.connectHost && priv && primary.connectHost === priv ? "private" : "public", loadBalanceEnabled: nextNodes.length > 0, loadBalanceStrategy: strategy, ...(changed ? { isRunning: false } : {}) };
      await updateTunnel(tunnelId, patch as any);
      if (epsChanged && (existingHops as any[]).length >= 2) {
        const nextHops = (existingHops as any[]).map((h) => ({ hostId: Number(h.hostId), listenPort: Number(h.listenPort), mimicPort: Number(h.mimicPort || 0), connectHost: String(h.connectHost || "").trim() || null }));
        nextHops[nextHops.length - 1] = { hostId: primary.hostId, listenPort: primary.listenPort, mimicPort: primary.mimicPort, connectHost: primary.connectHost };
        await createTunnelHops(tunnelId, nextHops);
      }
      if (epsChanged) await replaceTunnelExitNodes(tunnelId, nextNodes);
      const refreshed = { ...cur, ...patch };
      if (epsChanged && mappedRules.length) {
        releaseHostPortReservations(held); held.length = 0;
        await mapWithConcurrency(mappedRules as any[], 8, async (rule) => {
          const rid = Number(rule.id || 0);
          if (usesSharedGostTunnelListener(refreshed)) { await reconcileForwardRuleTunnelExits(rule, refreshed); return; }
          const pref = rulePortsByHost.get(rid) || new Map<number, number>(), sharedP = primaryRuleId === rid ? Number(primary.listenPort || 0) : 0;
          let pRes: HostPortReservation | null = null;
          try {
            pRes = await reserveTunnelExitPort({ hostId: primary.hostId, preferredStart: primaryHost?.portRangeStart, preferredEnd: primaryHost?.portRangeEnd, currentPort: sharedP || Number(pref.get(primary.hostId) || 0), excludeRuleIds: [rid], allowSameTunnelListener: primaryRuleId === rid, excludeTunnelId: tunnelId });
            if (!pRes) throw new Error(`Exit Agent ${primaryHost?.name || primary.hostId} has no available rule port`);
            pref.set(primary.hostId, pRes.port);
            await db.update(forwardRules).set({ tunnelExitPort: pRes.port, isRunning: false, updatedAt: nowDate() } as any).where(eq(forwardRules.id, rid));
            touchTopology();
            await reconcileForwardRuleTunnelExits({ ...rule, tunnelExitPort: pRes.port, isRunning: false }, refreshed, pref);
          } finally { pRes?.release(); }
        });
      } else if (epsChanged || lbChanged) await reconcileTunnelRuleExitMappings(tunnelId);
      return { tunnel: refreshed, changed, previousHostIds: prevHosts, nextHostIds: nextHosts };
    } finally { releaseHostPortReservations(held); }
  });
}

export async function clearTunnelExitNodes(tunnelId: number) { const db = await getDb(); if (db) { await db.delete(tunnelExitNodes).where(eq(tunnelExitNodes.tunnelId, tunnelId)); touchTopology(); } }
export async function clearForwardRuleTunnelExits(ruleId: number) { const db = await getDb(); if (db) { await db.delete(forwardRuleTunnelExits).where(eq(forwardRuleTunnelExits.ruleId, ruleId)); touchTopology(); } }
export async function clearForwardRuleTunnelExitsByTunnel(tunnelId: number) { const db = await getDb(); if (db) { await db.delete(forwardRuleTunnelExits).where(eq(forwardRuleTunnelExits.tunnelId, tunnelId)); touchTopology(); } }
export async function getTunnelExitEndpoints(tunnel: any) {
  const extras = await getTunnelExitNodes(Number(tunnel?.id || 0));
  return [
    { seq: 0, exitNodeId: 0, hostId: Number(tunnel?.exitHostId || 0), listenPort: Number(tunnel?.listenPort || 0), mimicPort: Number(tunnel?.mimicPort || 0), connectHost: String(tunnel?.connectHost || "").trim() || null, primary: true, isEnabled: true },
    ...extras.map((n: any) => ({ seq: Number(n.seq), exitNodeId: Number(n.id), hostId: Number(n.hostId), listenPort: Number(n.listenPort), mimicPort: Number(n.mimicPort || 0), connectHost: String(n.connectHost || "").trim() || null, primary: false, isEnabled: dbBool(n.isEnabled, true) })),
  ].filter((e) => e.hostId > 0 && e.listenPort > 0 && e.isEnabled);
}
export async function replaceForwardRuleTunnelExits(ruleId: number, rows: Array<Omit<InsertForwardRuleTunnelExit, "id" | "ruleId" | "createdAt" | "updatedAt">>) {
  await withDatabaseTransaction(async () => {
    const db = await getDb(); if (!db) return;
    await db.delete(forwardRuleTunnelExits).where(eq(forwardRuleTunnelExits.ruleId, ruleId));
    const now = nowSec(), cols = ["ruleId", "tunnelId", "exitNodeId", "exitSeq", "exitHostId", "tunnelExitPort", "createdAt", "updatedAt"], upd = ["tunnelId", "exitSeq", "exitHostId", "tunnelExitPort", "updatedAt"];
    const suffix = getDatabaseKind() === "mysql" ? `ON DUPLICATE KEY UPDATE ${upd.map((c) => `${q(c)} = VALUES(${q(c)})`).join(", ")}` : `ON CONFLICT (${q("ruleId")}, ${q("exitNodeId")}) DO UPDATE SET ${upd.map((c) => `${q(c)} = excluded.${q(c)}`).join(", ")}`;
    const stmt = `INSERT INTO ${q("forward_rule_tunnel_exits")} (${cols.map(q).join(", ")}) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ${suffix}`;
    for (const r of rows) await executeRaw(stmt, [ruleId, Number(r.tunnelId), Number(r.exitNodeId), Number(r.exitSeq), Number(r.exitHostId), Number(r.tunnelExitPort), now, now]);
    touchTopology();
  });
}
async function setRuleExitPort(rule: any, ruleId: number, tunnelExitPort: number | null) {
  const db = await getDb(); if (db) { await db.update(forwardRules).set({ tunnelExitPort, isRunning: false, updatedAt: nowDate() } as any).where(eq(forwardRules.id, ruleId)); touchTopology(); }
  rule.tunnelExitPort = tunnelExitPort; rule.isRunning = false;
}
export async function reconcileForwardRuleTunnelExits(rule: any, tunnel: any, preferredPorts: ReadonlyMap<number, number> = new Map()) {
  const ruleId = Number(rule?.id || 0), tunnelId = Number(tunnel?.id || rule?.tunnelId || 0);
  if (!ruleId || !tunnelId) return [];
  return withKeyedTaskLock(`rule-tunnel-exits:${ruleId}`, async () => {
    if (usesSharedGostTunnelListener(tunnel)) {
      const lp = Number(tunnel.listenPort || 0); if (lp <= 0) throw new Error("隧道缺少有效的出口中继端口");
      if (Number(rule.tunnelExitPort || 0) !== lp) await setRuleExitPort(rule, ruleId, lp);
      const eps = dbBool(tunnel.loadBalanceEnabled) ? (await getTunnelExitEndpoints(tunnel)).filter((e) => !e.primary) : [];
      const next = eps.map((e) => ({ tunnelId, exitNodeId: Number(e.exitNodeId), exitSeq: Number(e.seq), exitHostId: Number(e.hostId), tunnelExitPort: Number(e.listenPort) }));
      const sig = (rs: any[]) => JSON.stringify(rs.map((r) => [Number(r.exitNodeId), Number(r.exitSeq), Number(r.exitHostId), Number(r.tunnelExitPort)]).sort((a, b) => a[0] - b[0]));
      if (sig(await getForwardRuleTunnelExits(ruleId)) !== sig(next)) await replaceForwardRuleTunnelExits(ruleId, next);
      return next;
    }
    if (usesSharedTunnelPrimaryListener(tunnel)) {
      const cands = ((await getForwardRulesByTunnel(tunnelId)) as any[]).filter((c) => isActiveGost(c));
      if (!cands.some((c) => Number(c.id) === ruleId) && isActiveGost({ ...rule, forwardType: rule?.forwardType || "gost" }, true)) cands.push(rule);
      const prim = cands.filter((c) => Number(c?.id || 0) > 0).sort((a, b) => Number(a.id) - Number(b.id))[0], lp = Number((tunnel as any)?.listenPort || 0);
      if (prim && Number(prim.id) === ruleId && lp > 0 && Number(rule?.tunnelExitPort || 0) !== lp) await setRuleExitPort(rule, ruleId, lp);
    }
    if (!tunnelRuleNeedsExitPort(tunnel)) { if (Number(rule?.tunnelExitPort || 0) > 0) await setRuleExitPort(rule, ruleId, null); await clearForwardRuleTunnelExits(ruleId); return []; }
    const eps = (await getTunnelExitEndpoints(tunnel)).filter((e) => !e.primary);
    if (!dbBool((tunnel as any).loadBalanceEnabled) || !eps.length) { await clearForwardRuleTunnelExits(ruleId); return []; }
    const existing = await getForwardRuleTunnelExits(ruleId) as any[], byNode = new Map(existing.map((r) => [Number(r.exitNodeId), r])), byHost = new Map(existing.map((r) => [Number(r.exitHostId), r])), bySeq = new Map(existing.map((r) => [Number(r.exitSeq), r]));
    const reservedByHost = new Map<number, number[]>(), held: HostPortReservation[] = [], next: Array<Omit<InsertForwardRuleTunnelExit, "id" | "ruleId" | "createdAt" | "updatedAt">> = [];
    try {
      for (const ep of eps) {
        const hid = Number(ep.hostId), seqM = bySeq.get(Number(ep.seq)), ex = byNode.get(Number(ep.exitNodeId)) || byHost.get(hid) || (Number(seqM?.exitHostId) === hid ? seqM : undefined);
        const host = await getHostById(hid) as any, hp = reservedByHost.get(hid) || []; reservedByHost.set(hid, hp);
        const res = await reserveTunnelExitPort({ hostId: hid, preferredStart: host?.portRangeStart, preferredEnd: host?.portRangeEnd, currentPort: Number(ex?.tunnelExitPort || preferredPorts.get(hid) || 0), reservedPorts: hp, excludeRuleIds: [ruleId], excludeTunnelId: tunnelId });
        if (!res) throw new Error("出口 Agent 已无可用隧道端口");
        held.push(res); if (!hp.includes(res.port)) hp.push(res.port);
        next.push({ tunnelId, exitNodeId: Number(ep.exitNodeId), exitSeq: Number(ep.seq), exitHostId: hid, tunnelExitPort: res.port } as any);
      }
      await replaceForwardRuleTunnelExits(ruleId, next); return next;
    } finally { releaseHostPortReservations(held); }
  });
}
export async function reconcileTunnelRuleExitMappings(tunnelId: number) {
  const db = await getDb(), tunnel = db ? await getTunnelById(tunnelId) : null; if (!db || !tunnel) return;
  await mapWithConcurrency(await db.select().from(forwardRules).where(and(eq(forwardRules.tunnelId, tunnelId), eq(forwardRules.pendingDelete, false))) as any[], 12, (rule) => reconcileForwardRuleTunnelExits(rule, tunnel));
}
export async function createTunnelHops(tunnelId: number, hops: { hostId: number; listenPort: number; mimicPort?: number; connectHost?: string | null }[]) {
  return withDatabaseTransaction(async () => {
    const db = await getDb(); if (!db || !hops.length) return;
    await db.delete(tunnelHops).where(eq(tunnelHops.tunnelId, tunnelId));
    for (const [seq, h] of hops.entries()) await db.insert(tunnelHops).values({ tunnelId, seq, hostId: h.hostId, listenPort: h.listenPort, mimicPort: Number(h.mimicPort || 0), connectHost: h.connectHost ?? null });
    touchTopology();
  });
}
export async function deleteTunnelHops(tunnelId: number) { const db = await getDb(); if (db) { await db.delete(tunnelHops).where(eq(tunnelHops.tunnelId, tunnelId)); touchTopology(); } }
export async function getTunnelsByHopHost(hostId: number) {
  const db = await getDb(); if (!db) return [];
  const ids = uniquePositiveIds(((await db.select({ tunnelId: tunnelHops.tunnelId }).from(tunnelHops).where(eq(tunnelHops.hostId, hostId))) as any[]).map((r) => r.tunnelId));
  return ids.length ? chunkedQuery(ids, (c) => db.select().from(tunnels).where(inArray(tunnels.id, c)), 400) : [];
}
