import { HOST_NETWORK_SAMPLE_MAX_AGE_MS, hostNetworkSpeed } from "../shared/hostNetworkSpeed";
import { registerDatabaseCloseHook } from "./dbRuntime";

type Sample = { recordedAt: number; uptime: number; networkIn: number; networkOut: number };
type Entry = { latest: Sample; previous?: Sample; bootId: string };

export class HostNetworkLive {
  private readonly hosts = new Map<number, Entry>();
  constructor(private readonly now = Date.now, private readonly maxHosts = 4096) {}

  clear() { this.hosts.clear(); }
  size() { return this.hosts.size; }

  record(hostId: number, raw: any, bootId = "") {
    if (!Number.isSafeInteger(hostId) || hostId <= 0 || !raw) return false;
    const vals = [raw.networkIn, raw.networkOut, raw.uptime];
    if (vals.some((v) => v == null || v === "" || !Number.isFinite(Number(v)) || Number(v) < 0)) return false;
    const nowMs = this.now();
    const normBootId = String(bootId || "").slice(0, 128);
    const sample: Sample = { networkIn: Number(vals[0]), networkOut: Number(vals[1]), uptime: Number(vals[2]), recordedAt: nowMs };
    const entry = this.hosts.get(hostId), reboot = !!entry && !!normBootId && !!entry.bootId && normBootId !== entry.bootId;
    if (entry && !reboot && sample.uptime < entry.latest.uptime) return false;
    const previous = entry && !reboot ? (sample.uptime === entry.latest.uptime ? entry.previous : entry.latest) : undefined;
    this.hosts.delete(hostId);
    this.hosts.set(hostId, { latest: sample, previous, bootId: normBootId || entry?.bootId || "" });
    if (this.hosts.size > this.maxHosts) {
      for (const [hid, e] of this.hosts) {
        if (nowMs - e.latest.recordedAt > HOST_NETWORK_SAMPLE_MAX_AGE_MS) this.hosts.delete(hid);
      }
      while (this.hosts.size > this.maxHosts) {
        const oldest = this.hosts.keys().next().value;
        if (oldest === undefined) break;
        this.hosts.delete(oldest);
      }
    }
    return true;
  }
  snapshots(hostId: number) {
    const entry = this.hosts.get(hostId); if (!entry) return null;
    const age = this.now() - entry.latest.recordedAt;
    if (age > HOST_NETWORK_SAMPLE_MAX_AGE_MS || age < -HOST_NETWORK_SAMPLE_MAX_AGE_MS) { this.hosts.delete(hostId); return null; }
    return [entry.latest, entry.previous].filter((s): s is Sample => !!s).map((s, i) => ({ ...s, hostId, id: 0, rn: i + 1, recordedAt: new Date(s.recordedAt) }));
  }
  merge<T extends { hostId?: unknown; recordedAt?: unknown }>(row: T): T {
    const samples = this.snapshots(Number(row.hostId)); if (!samples) return row;
    const [latest, previous] = samples, storedAt = new Date(row.recordedAt as any).getTime();
    if (Number.isFinite(storedAt) && storedAt > latest.recordedAt.getTime()) return row;
    const speed = hostNetworkSpeed(latest, previous, { now: this.now() });
    return { ...row, networkIn: latest.networkIn, networkOut: latest.networkOut, uptime: latest.uptime, networkRecordedAt: latest.recordedAt, networkSpeedIn: speed.in, networkSpeedOut: speed.out };
  }
}

export const hostNetworkLive = new HostNetworkLive();
registerDatabaseCloseHook(() => hostNetworkLive.clear());
