export type HostAgentPanelUrl = { agentPanelUrlEnabled?: boolean | number | string | null; agentPanelUrl?: string | null };

export function normalizeAgentPanelUrl(value: unknown): string {
  const raw = String(value || "").trim();
  if (!raw || raw.length > 2048 || /[\s\\"'`$?#]/.test(raw)) return "";
  try {
    const url = new URL(raw);
    if ((url.protocol !== "http:" && url.protocol !== "https:") || !url.hostname || url.username || url.password || url.search || url.hash) return "";
    return url.toString().replace(/\/+$/, "");
  } catch { return ""; }
}

export function hostAgentPanelUrlOverride(host?: HostAgentPanelUrl | null): string {
  const e = host?.agentPanelUrlEnabled;
  return e === true || e === 1 || e === "1" || e === "true" ? normalizeAgentPanelUrl(host?.agentPanelUrl) : "";
}
