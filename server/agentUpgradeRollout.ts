import { isAgentVersionAtLeast, normalizeVersion } from "./agentRouteUtils";

export const AGENT_UPGRADE_WAVE_SIZE = 5;
export const AGENT_UPGRADE_WAVE_INTERVAL_MS = 15_000;
export const AGENT_UPGRADE_CANARY_SIZE = 1;

export type PlannedUpgradeWaveItem<T> = {
  host: T;
  wave: number;
  isCanary: boolean;
  delayMs: number;
  requestedAt: Date;
};

export function planAgentUpgradeWaves<T>(
  hosts: T[],
  now = Date.now(),
  waveSize = AGENT_UPGRADE_WAVE_SIZE,
  waveIntervalMs = AGENT_UPGRADE_WAVE_INTERVAL_MS,
): PlannedUpgradeWaveItem<T>[] {
  const normalizedWaveSize = Math.max(1, Math.floor(waveSize));
  const normalizedInterval = Math.max(1_000, Math.floor(waveIntervalMs));
  const useCanary = hosts.length > 1;
  return hosts.map((host, index) => {
    const isCanary = useCanary && index < AGENT_UPGRADE_CANARY_SIZE;
    const wave = useCanary
      ? (isCanary ? 0 : 1 + Math.floor((index - AGENT_UPGRADE_CANARY_SIZE) / normalizedWaveSize))
      : 0;
    const delayMs = wave * normalizedInterval;
    return {
      host,
      wave,
      isCanary,
      delayMs,
      requestedAt: new Date(now + delayMs),
    };
  });
}

export type CanaryHealthCheckHost = {
  id: number;
  isOnline?: boolean | null;
  agentVersion?: string | null;
  agentUpgradeRequested?: boolean | null;
};

export type CanaryGateVerdict = {
  ok: boolean;
  reason?: string;
};

/**
 * Gates post-canary upgrade waves: halts rollout if any canary host dropped offline without
 * reaching the target version (indicating a failed/crash-looping upgrade).
 */
export function evaluateCanaryUpgradeGate(
  canaries: CanaryHealthCheckHost[],
  targetVersion: string,
): CanaryGateVerdict {
  if (canaries.length === 0) return { ok: true };
  for (const c of canaries) {
    const cur = normalizeVersion(c.agentVersion);
    const upgraded = Boolean(cur && isAgentVersionAtLeast(cur, targetVersion));
    if (c.isOnline === false && !upgraded) {
      return { ok: false, reason: `canary host=${c.id} went offline before reaching v${targetVersion}` };
    }
  }
  return { ok: true };
}
