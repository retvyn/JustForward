import { isAgentVersionAtLeast, normalizeVersion } from "./agentRoutes";
import { optDate } from "./repositories/repositoryUtils";

export const AGENT_UPGRADE_REQUEST_TTL_MS = 600_000;
export const AGENT_UPGRADE_BATCH_CONCURRENCY = 16;

export type PlannedUpgradeWaveItem<T> = { host: T; wave: number; isCanary: boolean; delayMs: number; requestedAt: Date };
export type AgentUpgradeRolloutHost = { id: number; name?: string | null; isOnline?: boolean | null; agentVersion?: string | null; agentUpgradeRequested?: boolean | null };
export type AgentUpgradeRolloutDeps = {
  getHostById?: (hostId: number) => Promise<AgentUpgradeRolloutHost | null | undefined>;
  requestHostAgentUpgrade: (hostId: number, targetVersion: string, releaseVersion?: string | null, requestedAt?: Date | null) => Promise<unknown>;
  clearHostAgentUpgradeRequest?: (hostId: number) => Promise<unknown>;
  pushAgentUpgrade: (hostId: number, targetVersion: string, releaseVersion?: string | null, githubAccelerator?: string) => boolean;
  readGithubAccelerator: () => Promise<{ enabled: boolean; url: string }>;
  log?: (level: "info" | "warn", message: string) => void;
  now?: () => number;
  concurrency?: number;
};

export const parseUpgradeRequestedAtMs = (raw: unknown) => optDate(raw)?.getTime() ?? 0;
export const isAgentUpgradeRequestExpired = (requestedAt: unknown, nowMs = Date.now(), ttlMs = AGENT_UPGRADE_REQUEST_TTL_MS) => {
  const r = parseUpgradeRequestedAtMs(requestedAt);
  return r > 0 && nowMs - r >= Math.max(1_000, ttlMs);
};

/**
 * Plans a full-batch immediate Agent upgrade: every target host is dispatched in wave 0
 * with delayMs = 0 and no canary gating.
 */
export function planAgentUpgradeWaves<T>(hosts: T[], now = Date.now()): PlannedUpgradeWaveItem<T>[] {
  const requestedAt = new Date(now);
  return hosts.map((host) => ({ host, wave: 0, isCanary: false, delayMs: 0, requestedAt }));
}

export class AgentUpgradeRolloutManager {
  activeCount = () => 0;
  pendingHostIds = (): number[] => [];
  cancelHosts(_hostIds: Iterable<number>) {}
  clearAll() {}

  async startRollout<T extends { id: number; name?: string | null; agentVersion?: string | null }>({
    planned,
    targetVersion,
    releaseVersion,
    deps,
  }: {
    planned: PlannedUpgradeWaveItem<T>[];
    targetVersion: string;
    releaseVersion: string;
    deps: AgentUpgradeRolloutDeps;
  }) {
    if (!planned.length) return { requested: 0, pushed: 0, scheduled: 0, rolloutId: null as number | null };
    const now = deps.now ?? Date.now;
    const concurrency = Math.max(1, Math.min(64, Math.floor(deps.concurrency ?? AGENT_UPGRADE_BATCH_CONCURRENCY)));
    const accel = await deps.readGithubAccelerator();
    const accelUrl = accel.enabled ? accel.url : undefined;
    const seen = new Set<number>();
    const items = planned.filter((item) => {
      const hid = Number(item.host.id);
      if (!Number.isInteger(hid) || hid <= 0 || seen.has(hid)) return false;
      const cur = normalizeVersion(item.host.agentVersion);
      if (cur && isAgentVersionAtLeast(cur, targetVersion)) return false;
      seen.add(hid);
      return true;
    });
    let requested = 0;
    let pushed = 0;
    let cursor = 0;
    const worker = async () => {
      while (cursor < items.length) {
        const item = items[cursor++];
        const hid = Number(item.host.id);
        deps.log?.("info", `[AgentUpgrade] request host=${hid} name=${item.host.name || hid} current=${normalizeVersion(item.host.agentVersion) || "-"} target=${targetVersion} batch=full`);
        try {
          await deps.requestHostAgentUpgrade(hid, targetVersion, releaseVersion, new Date(now()));
          requested += 1;
          if (deps.pushAgentUpgrade(hid, targetVersion, releaseVersion, accelUrl)) pushed += 1;
        } catch (err) {
          deps.log?.("warn", `[AgentUpgrade] host=${hid} dispatch failed: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(concurrency, items.length) }, () => worker()));
    return { requested, pushed, scheduled: 0, rolloutId: null as number | null };
  }
}

export const agentUpgradeRolloutManager = new AgentUpgradeRolloutManager();
