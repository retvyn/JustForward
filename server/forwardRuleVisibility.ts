const posId = (v: unknown) => { const id = Number(v || 0); return Number.isInteger(id) && id > 0 ? id : 0; };

export const isManagedForwardGroupChildRule = (rule: any) => posId(rule?.forwardGroupRuleId) > 0 || posId(rule?.forwardGroupMemberId) > 0;
export const filterForwardRulesForUserSurface = <T>(rules: T[]) => rules.filter((r) => !isManagedForwardGroupChildRule(r));
export const gateForwardRulesForUserSurface = <T extends Record<string, any>>(rules: T[], hasResourceAccess: (rule: T) => boolean) =>
  filterForwardRulesForUserSurface(rules).map((r) => hasResourceAccess(r) ? r : { ...r, isEnabled: false, resourceAccessAllowed: false, resourceAccessDenied: true });
