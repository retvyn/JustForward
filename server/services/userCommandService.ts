import { appendPanelLog } from "../_core/panelLogger";
import * as db from "../db";
import { refreshUserForwardEndpoints } from "../routers/helpers";
import { trafficBillingUserLockKey, withKeyedTaskLock } from "../keyedTaskLock";

type CommandActor = { id: number; role?: string };
type UserToggleInput = { actor: CommandActor; targetUserId: number; enabled: boolean; reasonPrefix?: string };

async function requireTargetUser(userId: number) {
  const target = await db.getUserById(userId);
  if (!target) throw new Error("用户不存在");
  return target;
}

async function recoverForwardAccess(userId: number, reasonPrefix: string) {
  const recovery = await db.recoverUserForwardAccessIfEligible(userId);
  if (recovery.restored) await refreshUserForwardEndpoints(userId, `${reasonPrefix}-forward-restored`);
  return recovery;
}

export async function setUserAccountEnabledCommand(input: UserToggleInput) {
  if (!input.enabled && input.targetUserId === input.actor.id) throw new Error("不能禁用当前登录账户");
  const target = await requireTargetUser(input.targetUserId);
  if (!input.enabled && String(target.role) === "admin") throw new Error("不能禁用管理员账户");
  await db.setUserAccountEnabled(input.targetUserId, input.enabled);
  const prefix = input.reasonPrefix || "user-account";
  let forwardAccessRestored = false;
  if (!input.enabled) await refreshUserForwardEndpoints(input.targetUserId, `${prefix}-disabled`);
  else forwardAccessRestored = (await recoverForwardAccess(input.targetUserId, `${prefix}-enabled`)).restored;
  appendPanelLog("info", `[UserCommand] action=account.${input.enabled ? "enable" : "disable"} actor=${input.actor.id} target=${input.targetUserId}`);
  return { target, forwardAccessRestored };
}

export async function setUserForwardAccessCommand(input: UserToggleInput) {
  const target = await requireTargetUser(input.targetUserId);
  if (String(target.role) === "admin") throw new Error("管理员默认拥有全部转发权限");
  await db.updateUserManualEntitlements(input.targetUserId, { manualCanAddRules: input.enabled, forwardAccessPauseReason: input.enabled ? null : "manual" });
  if (!input.enabled) await db.disableAllUserRules(input.targetUserId);
  await refreshUserForwardEndpoints(input.targetUserId, `${input.reasonPrefix || "user-forward"}-${input.enabled ? "enabled" : "disabled"}`);
  appendPanelLog("info", `[UserCommand] action=forward.${input.enabled ? "enable" : "disable"} actor=${input.actor.id} target=${input.targetUserId}`);
  return { target };
}

export async function resetUserTrafficCommand(input: { actor: CommandActor; targetUserId: number; reasonPrefix?: string }) {
  const target = await requireTargetUser(input.targetUserId);
  await withKeyedTaskLock(trafficBillingUserLockKey(input.targetUserId), () => db.resetUserTrafficAndBillingUsage(input.targetUserId));
  const recovery = await recoverForwardAccess(input.targetUserId, input.reasonPrefix || "user-traffic-reset");
  appendPanelLog("info", `[UserCommand] action=traffic.reset actor=${input.actor.id} target=${input.targetUserId}`);
  return { target, forwardAccessRestored: recovery.restored };
}
