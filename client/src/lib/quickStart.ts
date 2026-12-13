export type QuickStartStats = {
  totalHosts: number;
  onlineHosts: number;
  totalTunnels: number;
  totalForwardGroups: number;
  totalRules: number;
};

export type QuickStartEvaluation = {
  hostsDone: boolean;
  linksDone: boolean;
  rulesDone: boolean;
  completedCount: number;
  allDone: boolean;
};

export function evaluateQuickStart(stats?: Partial<QuickStartStats> | null): QuickStartEvaluation {
  const hostsDone = (Number(stats?.totalHosts) || 0) > 0;
  const linksDone = (Number(stats?.totalTunnels) || 0) > 0 || (Number(stats?.totalForwardGroups) || 0) > 0;
  const rulesDone = (Number(stats?.totalRules) || 0) > 0;
  const completedCount = Number(hostsDone) + Number(linksDone) + Number(rulesDone);
  return {
    hostsDone,
    linksDone,
    rulesDone,
    completedCount,
    allDone: hostsDone && linksDone && rulesDone,
  };
}
