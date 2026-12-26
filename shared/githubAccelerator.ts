export type GithubAcceleratorConfig = { enabled?: boolean; url?: string | null };
export type GithubAcceleratorSettings = GithubAcceleratorConfig & { panelUpdateEnabled?: boolean };
export type EffectiveGithubAccelerator = { enabled: boolean; url: string };

export const GITHUB_REPO_URL = "https://github.com/retvyn/JustForward";
export const GHCR_DOCKER_IMAGE = "ghcr.io/retvyn/justforward";
export const PANEL_OVERLAY_ASSET_NAME = "justforward-panel-overlay.tar.gz";
export const AGENT_INSTALLER_RAW_URL = "https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh";

export function normalizeGithubAcceleratorUrl(value: unknown): string {
  const url = String(value || "").trim().replace(/\/+$/, "");
  if (!/^https?:\/\/[^\s"'`\\<>]+$/i.test(url)) return "";
  try {
    const p = new URL(url);
    return (p.protocol === "http:" || p.protocol === "https:") && p.hostname && !p.username && !p.password && !p.search && !p.hash && !/\/https?:\/?/i.test(p.pathname) ? url : "";
  } catch { return ""; }
}
export function isGithubDownloadUrl(value: unknown): boolean {
  try {
    const u = new URL(String(value || "")), h = u.hostname.toLowerCase();
    return (u.protocol === "http:" || u.protocol === "https:") && (h === "github.com" || h.endsWith(".github.com") || h === "githubusercontent.com" || h.endsWith(".githubusercontent.com"));
  } catch { return false; }
}
export const effectiveGithubAccelerator = (config?: GithubAcceleratorConfig | null): EffectiveGithubAccelerator => {
  const url = normalizeGithubAcceleratorUrl(config?.url);
  return { enabled: !!config?.enabled && !!url, url };
};
export const panelUpdateGithubAccelerator = (settings?: GithubAcceleratorSettings | null): EffectiveGithubAccelerator =>
  effectiveGithubAccelerator({ enabled: !!settings?.enabled && settings?.panelUpdateEnabled !== false, url: settings?.url });
export function applyGithubAccelerator(value: string, config?: GithubAcceleratorConfig | null): string {
  const src = String(value || "").trim(), acc = effectiveGithubAccelerator(config);
  return !acc.enabled || !isGithubDownloadUrl(src) || src === acc.url || src.startsWith(`${acc.url}/`) ? src : `${acc.url}/${src}`;
}
export function githubDownloadCandidates(value: string, config?: GithubAcceleratorConfig | null): string[] {
  const src = String(value || "").trim();
  if (!src) return [];
  const acc = applyGithubAccelerator(src, config);
  return acc && acc !== src ? [acc, src] : [src];
}
export function dockerImageCandidatesForVersion(version: string, configuredImage?: string | null): string[] {
  const norm = String(version || "").trim().replace(/^v/i, ""), raw = String(configuredImage || "").trim();
  const clean = raw.replace(/^https?:\/\//i, "").trim().split("@")[0] || "", colon = clean.lastIndexOf(":");
  return [`${(raw ? (colon > clean.lastIndexOf("/") ? clean.slice(0, colon) : clean) : GHCR_DOCKER_IMAGE) || GHCR_DOCKER_IMAGE}:v${norm}`];
}
export const shellSingleQuote = (value: unknown) => `'${String(value ?? "").replace(/'/g, `'\\''`)}'`;
export function buildDockerComposePanelCommand(options?: { targetVersion?: string | null }) {
  const norm = String(options?.targetVersion || "").trim().replace(/^v/i, "");
  return norm && /^[0-9A-Za-z._-]+$/.test(norm)
    ? `sed -i.bak -E 's#(image:[[:space:]]*[^:@[:space:]]+)(:[^[:space:]]+)?#\\1:v${norm}#' docker-compose.yml && rm -f docker-compose.yml.bak && docker compose pull && docker compose up -d`
    : "docker compose pull && docker compose up -d";
}
export function buildAgentInstallerCommand(options: { action: "install" | "uninstall"; panelUrl?: string; token?: string; accelerator?: GithubAcceleratorConfig | null }) {
  const acc = effectiveGithubAccelerator(options.accelerator), scriptUrl = applyGithubAccelerator(AGENT_INSTALLER_RAW_URL, acc);
  const panelArg = options.panelUrl ? ` --panel ${shellSingleQuote(options.panelUrl)}` : "";
  if (options.action === "uninstall") return `curl -fsSL ${shellSingleQuote(scriptUrl)} | sh -s -- --uninstall${panelArg}`;
  return `curl -fsSL ${shellSingleQuote(scriptUrl)} | sh -s --${panelArg}${options.token ? ` --token ${shellSingleQuote(options.token)}` : ""}${acc.enabled ? ` --github-accelerator ${shellSingleQuote(acc.url)}` : ""}`;
}
