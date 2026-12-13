import { pushAgentRefresh } from "./agentEvents";
import * as db from "./db";
import { mapWithConcurrency } from "./asyncPool";
import { canUseForwardRuleResource, getLinkAccessScope } from "./linkAccessView";
import { pushTunnelEndpointRefresh } from "./routers/helpers";

export const RULE_RESOURCE_AUTHORIZATION_REVOKED_REASON = "资源授权已失效，请编辑规则并选择当前有权限的端口转发或隧道";
const posId = (v: unknown) => { const id = Number(v || 0); return Number.isInteger(id) && id > 0 ? id : 0; };
const dbBool = (v: unknown, fb = false) => (v == null || v === "" ? fb : v === true || v === 1 || v === "1" || String(v).trim().toLowerCase() === "true");

export async function reconcileUserRuleResourceAuthorization(userId: number) {
  const [rules, user] = await Promise.all([db.getForwardRules(userId), db.getUserById(userId)]);
  if (!user) throw new Error("用户不存在");
  const access = await getLinkAccessScope({ id: Number(user.id), role: String(user.role || "user") });
  const revoked = (rules as any[]).filter((r) => !canUseForwardRuleResource(r, access));
  const changed = revoked.filter((r) => dbBool(r.isEnabled) || dbBool(r.isRunning) || String(r.protocolBlockReason || "") !== RULE_RESOURCE_AUTHORIZATION_REVOKED_REASON);

  await mapWithConcurrency(changed, 8, (r) => db.updateForwardRule(Number(r.id), {
    isEnabled: false, isRunning: false, disabledByUser: false, disabledByTunnel: false, disabledByGroup: false, protocolBlockReason: RULE_RESOURCE_AUTHORIZATION_REVOKED_REASON,
  } as any));

  const groupIds = new Set(revoked.map((r) => posId(r.forwardGroupId)).filter(Boolean));
  const tunnelIds = new Set(changed.filter((r) => !posId(r.forwardGroupId)).map((r) => posId(r.tunnelId)).filter(Boolean));
  const hostIds = new Set(changed.filter((r) => !posId(r.forwardGroupId) && !posId(r.tunnelId)).map((r) => posId(r.hostId)).filter(Boolean));

  await mapWithConcurrency(Array.from(groupIds), 4, async (gid) => { await db.syncForwardGroupRules(gid); await db.runForwardGroupFailover(gid); });
  await mapWithConcurrency(Array.from(tunnelIds), 4, async (tid) => { const t = await db.getTunnelById(tid); if (t) await pushTunnelEndpointRefresh(t, "rule-resource-authorization-revoked", { urgent: true }); });
  for (const hid of hostIds) pushAgentRefresh(hid, "rule-resource-authorization-revoked", { urgent: true });
  return { disabledRuleIds: changed.map((r) => Number(r.id)), revokedRuleIds: revoked.map((r) => Number(r.id)) };
}
