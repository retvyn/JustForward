import { normalizeForwardRuleProtocol, type ForwardRuleProtocol } from "../shared/forwardTypes";
import { registerDatabaseCloseHook } from "./dbRuntime";

type ReservationEntry = { token: symbol; protocol: ForwardRuleProtocol };
type PortUsageCheck = (port: number) => Promise<boolean>;
export type HostPortReservation = { hostId: number; port: number; protocol: ForwardRuleProtocol; release: () => void };

const reservations = new Map<number, Map<number, ReservationEntry[]>>();
const normHostId = (v: unknown) => { const id = Number(v); return Number.isInteger(id) && id > 0 ? id : 0; };
const normPort = (v: unknown) => { const p = Number(v); return Number.isInteger(p) && p >= 1 && p <= 65535 ? p : 0; };

export function reservedHostPorts(hostIdValue: unknown, protocolValue: unknown) {
  normalizeForwardRuleProtocol(protocolValue, "both");
  const hostMap = reservations.get(normHostId(hostIdValue)), ports: number[] = [];
  if (hostMap) for (const [port, entries] of hostMap) if (entries.length > 0) ports.push(port);
  return ports;
}
export function tryReserveHostPort(hostIdVal: unknown, portVal: unknown, protocolVal: unknown): HostPortReservation | null {
  const hostId = normHostId(hostIdVal), port = normPort(portVal), protocol = normalizeForwardRuleProtocol(protocolVal, "both");
  if (!hostId || !port) return null;
  let hostMap = reservations.get(hostId); if (!hostMap) reservations.set(hostId, (hostMap = new Map()));
  const entries = hostMap.get(port) || []; if (entries.length > 0) return null;
  const token = Symbol(`host:${hostId}:port:${port}`);
  entries.push({ token, protocol }); hostMap.set(port, entries);
  let released = false;
  return {
    hostId, port, protocol,
    release: () => {
      if (released) return;
      released = true;
      const curHost = reservations.get(hostId), curEntries = curHost?.get(port); if (!curHost || !curEntries) return;
      const rem = curEntries.filter((e) => e.token !== token);
      if (rem.length) curHost.set(port, rem); else curHost.delete(port);
      if (!curHost.size) reservations.delete(hostId);
    },
  };
}
export async function reserveSpecificHostPort(options: { hostId: number; port: number; protocol: unknown; isUsed?: PortUsageCheck }): Promise<HostPortReservation | null> {
  const res = tryReserveHostPort(options.hostId, options.port, options.protocol); if (!res) return null;
  try { if (options.isUsed && await options.isUsed(res.port)) { res.release(); return null; } return res; }
  catch (err) { res.release(); throw err; }
}
export async function reserveAvailableHostPort(options: { hostId: number; protocol: unknown; findPort: (reservedPorts: number[]) => Promise<number | null>; isUsed?: PortUsageCheck; maxAttempts?: number }): Promise<HostPortReservation | null> {
  const max = Math.max(1, Math.min(256, Number(options.maxAttempts) || 64));
  for (let i = 0; i < max; i += 1) {
    const port = await options.findPort(reservedHostPorts(options.hostId, options.protocol)); if (!port) return null;
    const res = tryReserveHostPort(options.hostId, port, options.protocol); if (!res) continue;
    try { if (options.isUsed && await options.isUsed(port)) { res.release(); continue; } } catch (err) { res.release(); throw err; }
    return res;
  }
  return null;
}
export function releaseHostPortReservations(items: Iterable<HostPortReservation>) { for (const r of items) r.release(); }
export function clearAllHostPortReservations() { reservations.clear(); }
export function clearHostPortReservationsForTest() { clearAllHostPortReservations(); }
registerDatabaseCloseHook(clearAllHostPortReservations);
