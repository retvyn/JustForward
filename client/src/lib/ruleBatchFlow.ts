export type RuleBatchManageMode = "operate" | "copy" | "edit";
export type RuleBatchAccess = { hasRules: boolean };
export type RuleBatchStage = "selectRules" | "configureTarget" | "editRules" | "confirm" | "operate";

export const MAX_RULE_BATCH_SELECTION = 500;

export function selectPageRuleIds(
  currentIds: readonly number[],
  pageRuleIds: readonly number[],
  max = MAX_RULE_BATCH_SELECTION,
): { ids: number[]; capped: boolean } {
  const next = Array.from(new Set(currentIds.map(Number).filter(id => Number.isInteger(id) && id > 0)));
  const seen = new Set(next);
  let capped = false;
  for (const rawId of pageRuleIds) {
    const id = Number(rawId);
    if (!Number.isInteger(id) || id <= 0 || seen.has(id)) continue;
    if (next.length >= max) {
      capped = true;
      break;
    }
    seen.add(id);
    next.push(id);
  }
  return { ids: next, capped };
}

export function deselectPageRuleIds(currentIds: readonly number[], pageRuleIds: readonly number[]): number[] {
  const toRemove = new Set(pageRuleIds.map(Number));
  return currentIds.filter(id => !toRemove.has(Number(id)));
}

export function ruleBatchModes(): RuleBatchManageMode[] {
  return ["operate", "copy", "edit"];
}

export function ruleBatchModeAvailable(_mode: RuleBatchManageMode, access: RuleBatchAccess): boolean {
  return access.hasRules;
}

export function ruleBatchStages(mode: RuleBatchManageMode): readonly RuleBatchStage[] {
  switch (mode) {
    case "copy": return ["selectRules", "configureTarget", "confirm"];
    case "edit": return ["selectRules", "editRules"];
    default: return [mode];
  }
}

export function ruleBatchCanAdvance(mode: RuleBatchManageMode, step: number, state: {
  busy: boolean; selectedRules: number; selectedTargets: number;
}) {
  if (state.busy || step < 1 || step >= ruleBatchStages(mode).length) return false;
  return state.selectedRules > 0 && (step === 1 || state.selectedTargets > 0);
}
