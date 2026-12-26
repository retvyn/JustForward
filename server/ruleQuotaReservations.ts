import { withKeyedTaskLock } from "./boundedCache";
import { registerDatabaseCloseHook } from "./dbRuntime";

export type RuleQuotaReservation = { release: () => Promise<void> };
const pendingByUser = new Map<number, { rules: number; ports: number }>();
let gen = 0;
export async function reserveRuleCreateQuota(i: { userId: number; maxRules: number; maxPorts: number; getRuleCount: () => Promise<number>; getPortCount: () => Promise<number> }): Promise<RuleQuotaReservation> {
  const uid = Number(i.userId), mr = Math.max(0, Math.floor(Number(i.maxRules) || 0)), mp = Math.max(0, Math.floor(Number(i.maxPorts) || 0));
  if (!Number.isInteger(uid) || uid <= 0 || (!mr && !mp)) return { release: async () => undefined };
  return withKeyedTaskLock(`rule-create-quota:${uid}`, async () => {
    const myGen = gen, p = pendingByUser.get(uid) || { rules: 0, ports: 0 };
    const [rc, pc] = (await Promise.all([mr > 0 ? i.getRuleCount() : 0, mp > 0 ? i.getPortCount() : 0])).map(Number);
    if ((mr > 0 && !Number.isFinite(rc)) || (mp > 0 && !Number.isFinite(pc))) throw new Error("无法校验规则配额，请稍后重试");
    if (mr > 0 && rc + p.rules >= mr) throw new Error(`您已达到最大规则数量限制（${mr} 条）`);
    if (mp > 0 && pc + p.ports >= mp) throw new Error(`您已达到最大端口数量限制（${mp} 个）`);
    if (myGen !== gen) return { release: async () => undefined };
    pendingByUser.set(uid, { rules: p.rules + (mr > 0 ? 1 : 0), ports: p.ports + (mp > 0 ? 1 : 0) });
    let released = false;
    return { release: async () => { if (released) return; released = true; await withKeyedTaskLock(`rule-create-quota:${uid}`, async () => { if (myGen !== gen) return; const cur = pendingByUser.get(uid); if (!cur) return; const next = { rules: Math.max(0, cur.rules - (mr > 0 ? 1 : 0)), ports: Math.max(0, cur.ports - (mp > 0 ? 1 : 0)) }; if (!next.rules && !next.ports) pendingByUser.delete(uid); else pendingByUser.set(uid, next); }); } };
  });
}
export const getPendingRuleQuotaReservationCount = () => pendingByUser.size;
export const clearAllRuleQuotaReservations = () => { gen++; pendingByUser.clear(); }, clearRuleQuotaReservationsForTest = clearAllRuleQuotaReservations;
registerDatabaseCloseHook(clearAllRuleQuotaReservations);
