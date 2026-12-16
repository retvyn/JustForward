import { withKeyedTaskLock } from "./keyedTaskLock";
import { registerDatabaseCloseHook } from "./dbRuntime";

type PendingQuota = { rules: number; ports: number };
export type RuleQuotaReservation = { release: () => Promise<void> };

const pendingByUser = new Map<number, PendingQuota>();
let reservationGeneration = 0;

export async function reserveRuleCreateQuota(input: { userId: number; maxRules: number; maxPorts: number; getRuleCount: () => Promise<number>; getPortCount: () => Promise<number> }): Promise<RuleQuotaReservation> {
  const userId = Number(input.userId), maxRules = Math.max(0, Math.floor(Number(input.maxRules) || 0)), maxPorts = Math.max(0, Math.floor(Number(input.maxPorts) || 0));
  if (!Number.isInteger(userId) || userId <= 0 || (maxRules === 0 && maxPorts === 0)) return { release: async () => undefined };
  return withKeyedTaskLock(`rule-create-quota:${userId}`, async () => {
    const gen = reservationGeneration;
    const pending = pendingByUser.get(userId) || { rules: 0, ports: 0 };
    const [rawRuleCount, rawPortCount] = await Promise.all([maxRules > 0 ? input.getRuleCount() : Promise.resolve(0), maxPorts > 0 ? input.getPortCount() : Promise.resolve(0)]);
    const ruleCount = Number(rawRuleCount), portCount = Number(rawPortCount);
    if ((maxRules > 0 && !Number.isFinite(ruleCount)) || (maxPorts > 0 && !Number.isFinite(portCount))) {
      throw new Error("无法校验规则配额，请稍后重试");
    }
    if (maxRules > 0 && ruleCount + pending.rules >= maxRules) throw new Error(`您已达到最大规则数量限制（${maxRules} 条）`);
    if (maxPorts > 0 && portCount + pending.ports >= maxPorts) throw new Error(`您已达到最大端口数量限制（${maxPorts} 个）`);
    if (gen !== reservationGeneration) return { release: async () => undefined };
    pendingByUser.set(userId, { rules: pending.rules + (maxRules > 0 ? 1 : 0), ports: pending.ports + (maxPorts > 0 ? 1 : 0) });
    let released = false;
    return {
      release: async () => {
        if (released) return;
        released = true;
        await withKeyedTaskLock(`rule-create-quota:${userId}`, async () => {
          if (gen !== reservationGeneration) return;
          const cur = pendingByUser.get(userId); if (!cur) return;
          const next = { rules: Math.max(0, cur.rules - (maxRules > 0 ? 1 : 0)), ports: Math.max(0, cur.ports - (maxPorts > 0 ? 1 : 0)) };
          if (next.rules === 0 && next.ports === 0) pendingByUser.delete(userId); else pendingByUser.set(userId, next);
        });
      },
    };
  });
}

export const getPendingRuleQuotaReservationCount = () => pendingByUser.size;
export function clearAllRuleQuotaReservations() { reservationGeneration += 1; pendingByUser.clear(); }
export function clearRuleQuotaReservationsForTest() { clearAllRuleQuotaReservations(); }
registerDatabaseCloseHook(clearAllRuleQuotaReservations);
