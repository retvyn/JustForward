export const PANEL_MIGRATION_SCOPES = ["essential", "full"] as const;

export type PanelMigrationScope = (typeof PANEL_MIGRATION_SCOPES)[number];

export function normalizePanelMigrationScope(value: unknown): PanelMigrationScope {
  return String(value || "").trim().toLowerCase() === "essential" ? "essential" : "full";
}
