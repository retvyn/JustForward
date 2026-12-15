export type GithubAcceleratorConfig = {
  enabled?: boolean;
  url?: string | null;
};

export type GithubAcceleratorSettings = GithubAcceleratorConfig & {
  panelUpdateEnabled?: boolean;
};

export type EffectiveGithubAccelerator = {
  enabled: boolean;
  url: string;
};

export const DEFAULT_GITHUB_REPO_SLUG = "retvyn/JustForward";
export const GITHUB_REPO_URL = "https://github.com/retvyn/JustForward";
export const GHCR_DOCKER_IMAGE = "ghcr.io/retvyn/justforward";
export const PANEL_OVERLAY_ASSET_NAME = "justforward-panel-overlay.tar.gz";
export const AGENT_INSTALLER_RAW_URL =
  "https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh";

export function normalizeGithubAcceleratorUrl(value: unknown): string {
  const url = String(value || "").trim().replace(/\/+$/, "");
  if (!/^https?:\/\/[^\s"'`\\<>]+$/i.test(url)) return "";
  try {
    const parsed = new URL(url);
    if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || !parsed.hostname) return "";
    if (parsed.username || parsed.password || parsed.search || parsed.hash) return "";
    if (/\/https?:\/?/i.test(parsed.pathname)) return "";
    return url;
  } catch {
    return "";
  }
}

export function isGithubDownloadUrl(value: unknown): boolean {
  try {
    const url = new URL(String(value || ""));
    if (url.protocol !== "http:" && url.protocol !== "https:") return false;
    const hostname = url.hostname.toLowerCase();
    return hostname === "github.com"
      || hostname.endsWith(".github.com")
      || hostname === "githubusercontent.com"
      || hostname.endsWith(".githubusercontent.com");
  } catch {
    return false;
  }
}

export function effectiveGithubAccelerator(config?: GithubAcceleratorConfig | null): EffectiveGithubAccelerator {
  const url = normalizeGithubAcceleratorUrl(config?.url);
  return { enabled: !!config?.enabled && !!url, url };
}

export function panelUpdateGithubAccelerator(settings?: GithubAcceleratorSettings | null): EffectiveGithubAccelerator {
  return effectiveGithubAccelerator({
    enabled: !!settings?.enabled && settings?.panelUpdateEnabled !== false,
    url: settings?.url,
  });
}

export function applyGithubAccelerator(value: string, config?: GithubAcceleratorConfig | null): string {
  const sourceUrl = String(value || "").trim();
  const accelerator = effectiveGithubAccelerator(config);
  if (!accelerator.enabled || !isGithubDownloadUrl(sourceUrl)) return sourceUrl;
  if (sourceUrl === accelerator.url || sourceUrl.startsWith(`${accelerator.url}/`)) return sourceUrl;
  return `${accelerator.url}/${sourceUrl}`;
}

export function githubDownloadCandidates(value: string, config?: GithubAcceleratorConfig | null): string[] {
  const sourceUrl = String(value || "").trim();
  if (!sourceUrl) return [];
  const acceleratedUrl = applyGithubAccelerator(sourceUrl, config);
  return acceleratedUrl && acceleratedUrl !== sourceUrl ? [acceleratedUrl, sourceUrl] : [sourceUrl];
}

function stripDockerImageTagAndDigest(imageRef: string) {
  const clean = String(imageRef || "").trim().replace(/^https?:\/\//i, "").trim().split("@")[0] || "";
  const lastColon = clean.lastIndexOf(":");
  return lastColon > clean.lastIndexOf("/") ? clean.slice(0, lastColon) : clean;
}

export function dockerImageCandidatesForVersion(version: string, configuredImage?: string | null): string[] {
  const normalized = String(version || "").trim().replace(/^v/i, "");
  const rawImage = String(configuredImage || "").trim();
  const base = rawImage ? stripDockerImageTagAndDigest(rawImage) : GHCR_DOCKER_IMAGE;
  return [`${base || GHCR_DOCKER_IMAGE}:v${normalized}`];
}

export const shellSingleQuote = (value: unknown) => `'${String(value ?? "").replace(/'/g, `'\\''`)}'`;

export function buildDockerComposePanelCommand(options?: { targetVersion?: string | null }) {
  const normalized = String(options?.targetVersion || "").trim().replace(/^v/i, "");
  if (!normalized || !/^[0-9A-Za-z._-]+$/.test(normalized)) {
    return "docker compose pull && docker compose up -d";
  }
  return `sed -i.bak -E 's#(image:[[:space:]]*[^:@[:space:]]+)(:[^[:space:]]+)?#\\1:v${normalized}#' docker-compose.yml && rm -f docker-compose.yml.bak && docker compose pull && docker compose up -d`;
}

export function buildAgentInstallerCommand(options: {
  action: "install" | "uninstall";
  panelUrl?: string;
  token?: string;
  accelerator?: GithubAcceleratorConfig | null;
}) {
  const accelerator = effectiveGithubAccelerator(options.accelerator);
  const scriptUrl = applyGithubAccelerator(AGENT_INSTALLER_RAW_URL, accelerator);
  const panelArg = options.panelUrl ? ` --panel ${shellSingleQuote(options.panelUrl)}` : "";
  if (options.action === "uninstall") {
    return `curl -fsSL ${shellSingleQuote(scriptUrl)} | sh -s -- --uninstall${panelArg}`;
  }
  const tokenArg = options.token ? ` --token ${shellSingleQuote(options.token)}` : "";
  const acceleratorArg = accelerator.enabled ? ` --github-accelerator ${shellSingleQuote(accelerator.url)}` : "";
  return `curl -fsSL ${shellSingleQuote(scriptUrl)} | sh -s --${panelArg}${tokenArg}${acceleratorArg}`;
}
