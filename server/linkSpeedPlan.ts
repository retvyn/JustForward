import * as db from "./db";
import { forwardGroupRouteMembers } from "../shared/forwardGroup";
import type { LinkSpeedProtocol, LinkSpeedStatus } from "../shared/linkSpeed";
import { reserveAvailableHostPort, releaseHostPortReservations, type HostPortReservation } from "./portReservations";
import { defaultTunnelHostAddress, selectTunnelDialAddress, selectTunnelHopDialAddress } from "./tunnelAddressSelection";
import { requireTunnelProtocolEnabled } from "./forwardProtocolSettings";
import { hostTrafficExcluded } from "../shared/hostTrafficPolicy";
import { isReverseTunnel } from "../shared/tunnelDirection";
import { getHostExternallyOccupiedPorts } from "./hostOccupiedPorts";
import { gostMuxKeepaliveMetadata } from "./gostTunnelProtocol";

export type SpeedComponent = { kind: "receiver" | "proxy" | "gost" | "fxp"; port: number; listenHost: string; target?: string; tlsClient?: boolean; serverName?: string; certPem?: string; keyPem?: string; config?: any };
export type SpeedPlan = { hosts: Map<number, SpeedComponent[]>; sourceHostId: number; target: string; route: LinkSpeedStatus["route"]; reservations: HostPortReservation[]; limitMbps: number };
export const speedEndpoint = (host: string, port: number) => `${host.includes(":") && !host.startsWith("[") ? `[${host}]` : host}:${port}`;
const enabled = (v: unknown) => ![false, 0, "0", "false"].includes(v as any);
const GOST_TRANSPORTS = new Set(["tcp", "tls", "wss", "mtcp", "mtls", "mwss"]);

export async function buildLinkSpeedPlan(resource: any, type: "tunnel" | "chain", protocol: LinkSpeedProtocol, token: string, options: { entryHostId?: number; exitHostId?: number } = {}): Promise<SpeedPlan> {
  const plan: SpeedPlan = { hosts: new Map(), sourceHostId: 0, target: "", route: [], reservations: [], limitMbps: 0 }, hostCache = new Map<number, any>();
  const limit = (v: unknown) => { const n = Number(v); if (n > 0) plan.limitMbps = plan.limitMbps > 0 ? Math.min(plan.limitMbps, n) : n; };
  const host = async (id: number) => {
    if (!hostCache.has(id)) {
      const row = await db.getHostById(id);
      if (!row?.agentToken || !row.isOnline || hostTrafficExcluded(row)) throw new Error(`主机 ${row?.name || id} 离线、未绑定 Agent 或因月流量达限已在隧道中禁用`);
      hostCache.set(id, row);
    }
    return hostCache.get(id);
  };
  const allocate = async (id: number, tunnel?: any, lp: LinkSpeedProtocol | "both" = "both") => {
    const row = await host(id);
    const res = await reserveAvailableHostPort({ hostId: id, protocol: lp, findPort: (r) => db.findAvailablePort(id, tunnel?.portRangeStart, tunnel?.portRangeEnd, lp, [...r, ...getHostExternallyOccupiedPorts(id, lp)]), isUsed: (p) => db.isPortUsedOnHost(id, p, undefined, lp) });
    if (!res) throw new Error(`主机 ${row.name} 没有可用的测速端口`);
    plan.reservations.push(res); return res.port;
  };
  const add = (id: number, c: SpeedComponent) => { plan.hosts.set(id, [...(plan.hosts.get(id) || []), c]); };
  const routeNode = async (id: number, transport: string) => { const r = await host(id); return { hostId: id, name: String(r.name || `#${id}`), transport, agentVersion: String(r.agentVersion || "").trim() || undefined, osInfo: String(r.osInfo || "").trim().slice(0, 160) || undefined }; };

  try {
    if (!enabled(resource.isEnabled)) throw new Error("请先启用链路");
    if (type === "tunnel" && isReverseTunnel(resource) && resource.mode === "tls") throw new Error("GOST TLS 反向隧道支持链路自测，吞吐量测速暂未适配");
    limit(resource.rateLimitMbps);
    const segments: Array<{ hostId: number; tunnel?: any; connectHost?: string }> = [];
    if (type === "tunnel") {
      const configuredEntries = await db.resolveTunnelEntryHostIds(resource);
      const entryIds = configuredEntries.length ? configuredEntries : (Number(resource.entryHostId) > 0 ? [Number(resource.entryHostId)] : []);
      const extraExits = ((await db.getTunnelExitNodes(Number(resource.id))) as any[])
        .filter((n) => enabled(n?.isEnabled ?? true) && Number(n?.hostId || 0) > 0)
        .sort((a, b) => Number(a?.seq || 0) - Number(b?.seq || 0));
      const exitEndpoints: Array<{ hostId: number; connectHost: string | null }> = [];
      const seenExits = new Set<number>();
      if (Number(resource.exitHostId) > 0) {
        seenExits.add(Number(resource.exitHostId));
        exitEndpoints.push({ hostId: Number(resource.exitHostId), connectHost: resource.connectHost ?? null });
      }
      for (const ex of extraExits) {
        const hid = Number(ex.hostId);
        if (hid > 0 && !seenExits.has(hid)) { seenExits.add(hid); exitEndpoints.push({ hostId: hid, connectHost: ex.connectHost ?? null }); }
      }
      const candidateIds = Array.from(new Set([...entryIds, ...exitEndpoints.map((e) => e.hostId)]));
      const hostRows = new Map<number, any>((candidateIds.length ? await db.getHostsByIds(candidateIds) as any[] : []).map((h) => [Number(h.id), h]));
      const hostReady = (hid: number) => { const r = hostRows.get(hid); return !!r?.agentToken && !!r.isOnline && !hostTrafficExcluded(r); };

      let selectedEntryId = Number(options.entryHostId || 0);
      if (selectedEntryId > 0) {
        if (!entryIds.includes(selectedEntryId)) throw new Error("所选入口主机不属于当前隧道");
      } else {
        selectedEntryId = entryIds.find(hostReady) ?? entryIds[0] ?? Number(resource.entryHostId || 0);
      }

      let selectedExit = Number(options.exitHostId || 0) > 0
        ? exitEndpoints.find((e) => e.hostId === Number(options.exitHostId))
        : (exitEndpoints.find((e) => hostReady(e.hostId)) ?? exitEndpoints[0]);
      if (Number(options.exitHostId || 0) > 0 && !selectedExit) throw new Error("所选出口主机不属于当前隧道");
      if (!selectedExit) selectedExit = { hostId: Number(resource.exitHostId || 0), connectHost: resource.connectHost ?? null };
      if (selectedEntryId <= 0 || selectedExit.hostId <= 0) throw new Error("隧道缺少有效的入口或出口主机");
      if (selectedEntryId === selectedExit.hostId) throw new Error("测速入口主机和出口主机不能相同");

      const selectedTunnel = { ...resource, entryHostId: selectedEntryId, exitHostId: selectedExit.hostId, connectHost: selectedExit.connectHost };
      segments.push({ hostId: selectedEntryId, tunnel: selectedTunnel });
    } else {
      if (resource.groupMode !== "chain") throw new Error("请选择转发链进行测速");
      if (resource.protocol && resource.protocol !== "both" && resource.protocol !== protocol) throw new Error(`此转发链未启用 ${protocol.toUpperCase()}`);
      if (resource.entryGroupId) {
        const g = await db.getForwardGroupById(Number(resource.entryGroupId)), entry = g && enabled(g.isEnabled) && forwardGroupRouteMembers(g).find((m: any) => m.memberType === "host");
        if (!entry) throw new Error("入口组没有可用入口");
        segments.push({ hostId: Number(entry.hostId), connectHost: entry.connectHost });
      }
      for (const m of forwardGroupRouteMembers(resource)) {
        if (m.memberType === "tunnel") { const t = await db.getTunnelById(Number(m.tunnelId)); if (!t) throw new Error("转发链中的隧道不存在"); segments.push({ hostId: Number(t.entryHostId), tunnel: t, connectHost: m.connectHost }); }
        else segments.push({ hostId: Number(m.hostId), connectHost: m.connectHost });
      }
    }
    if (!segments.length) throw new Error("没有可测速的节点");
    const last = segments.at(-1)!, finalHostId = Number(last.tunnel?.exitHostId || last.hostId), receiverPort = await allocate(finalHostId, undefined, protocol);
    add(finalHostId, { kind: "receiver", port: receiverPort, listenHost: last.tunnel ? "127.0.0.1" : "" });
    let next = { hostId: finalHostId, host: last.tunnel ? "127.0.0.1" : String(last.connectHost || defaultTunnelHostAddress(await host(finalHostId))), port: receiverPort };
    let orderedRoute: LinkSpeedStatus["route"] = last.tunnel ? [] : [await routeNode(finalHostId, "接收端")];
    for (let s = segments.length - 1; s >= 0; s--) {
      const { hostId: entryId, tunnel, connectHost } = segments[s];
      if (!tunnel && s === segments.length - 1) continue;
      const entryPort = await allocate(entryId, tunnel, protocol), localOnly = s === 0;
      const targetFor = (hid: number) => speedEndpoint(next.hostId === hid ? "127.0.0.1" : next.host, next.port);
      if (!tunnel) { add(entryId, { kind: "proxy", port: entryPort, listenHost: localOnly ? "127.0.0.1" : "", target: targetFor(entryId) }); orderedRoute.unshift(await routeNode(entryId, `直连 ${protocol.toUpperCase()}`)); }
      else {
        if (!enabled(tunnel.isEnabled)) throw new Error(`隧道 ${tunnel.name} 已停用`);
        await requireTunnelProtocolEnabled(tunnel); limit(tunnel.rateLimitMbps);
        const storedHops = await db.getTunnelHops(Number(tunnel.id));
        const hasMultiHops = storedHops.length >= 3;
        let hops: any[] = hasMultiHops
          ? [{ hostId: entryId }, ...storedHops.slice(1, -1), { ...storedHops.at(-1), hostId: Number(tunnel.exitHostId), connectHost: tunnel.connectHost ?? storedHops.at(-1)?.connectHost ?? null }]
          : [{ hostId: entryId }, { hostId: Number(tunnel.exitHostId), connectHost: tunnel.connectHost ?? null }];
        if (tunnel.relayMode === "failover" && hops.length > 2) hops = [hops[0], hops[1], hops.at(-1)];
        if (Number(hops[0].hostId) !== entryId || Number(hops.at(-1).hostId) !== Number(tunnel.exitHostId)) throw new Error("隧道拓扑已变化，请刷新后重试");
        if (new Set(hops.map((h) => Number(h.hostId))).size !== hops.length) throw new Error("隧道存在重复节点");
        const ports = [entryPort], addresses = ["127.0.0.1"];
        for (const h of hops.slice(1)) ports.push(await allocate(Number(h.hostId), undefined, "tcp"));
        for (let i = 1; i < hops.length; i++) {
          const row = await host(Number(hops[i].hostId)), addr = hasMultiHops ? selectTunnelHopDialAddress(hops[i], row, tunnel) : selectTunnelDialAddress(tunnel, row);
          if (!addr) throw new Error(`主机 ${row.name} 缺少链路地址`);
          addresses.push(addr);
        }
        const transport = String(tunnel.mode);
        if (transport === "justforward" || transport === "nginx_stream") throw new Error("不支持已移除的隧道模式，仅支持 GOST 隧道");
        if (!GOST_TRANSPORTS.has(transport)) throw new Error(`暂不支持 ${transport} 链路测速`);
        const auth = { username: "link-speed", password: token };
        const muxMeta = gostMuxKeepaliveMetadata(transport);
        const relayMeta = { nodelay: true, ...(muxMeta || {}) };
        for (let i = 1; i < hops.length; i++) add(Number(hops[i].hostId), { kind: "gost", port: ports[i], listenHost: "", config: { services: [{ name: `speed-hop-${i}`, addr: `:${ports[i]}`, handler: { type: "relay", auth, metadata: { ...relayMeta } }, listener: { type: transport, ...(muxMeta ? { metadata: { ...muxMeta } } : {}) } }] } });
        const chain = { name: "speed-chain", hops: hops.slice(1).map((_, idx) => ({ name: `hop-${idx}`, nodes: [{ name: `node-${idx}`, addr: speedEndpoint(addresses[idx + 1], ports[idx + 1]), connector: { type: "relay", auth, metadata: { ...relayMeta } }, dialer: { type: transport, ...(muxMeta ? { metadata: { ...muxMeta } } : {}) } }] })) };
        add(entryId, {
          kind: "gost", port: entryPort, listenHost: localOnly ? "127.0.0.1" : "",
          config: {
            services: [{ name: "speed-entry", addr: speedEndpoint(localOnly ? "127.0.0.1" : "", entryPort), handler: { type: protocol, chain: chain.name, metadata: { "chain.strict": true } }, listener: { type: protocol, ...(protocol === "udp" ? { metadata: { keepalive: true, ttl: "90s", readBufferSize: "65535", readQueueSize: "1024" } } : {}) }, forwarder: { nodes: [{ name: "target", addr: targetFor(Number(tunnel.exitHostId)), connector: { type: protocol }, dialer: { type: protocol } }] } }],
            chains: [chain],
          },
        });
        orderedRoute = [...(await Promise.all(hops.map((h) => routeNode(Number(h.hostId), transport)))), ...orderedRoute];
      }
      next = { hostId: entryId, host: String(connectHost || defaultTunnelHostAddress(await host(entryId))), port: entryPort };
    }
    plan.sourceHostId = segments[0].hostId; plan.target = speedEndpoint("127.0.0.1", next.port);
    plan.route = orderedRoute.filter((n, i, all) => i === 0 || all[i - 1].hostId !== n.hostId);
    if (plan.route.length < 2) throw new Error("链路测速至少需要两台主机");
    return plan;
  } catch (error) { releaseHostPortReservations(plan.reservations); throw error; }
}
