declare const __JUSTFORWARD_APP_VERSION__: string | undefined;
declare const __JUSTFORWARD_AGENT_VERSION__: string | undefined;

const RELEASE_SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const normVer = (value: string | null | undefined) => String(value ?? "").trim().replace(/^v/i, "").trim();

export function formatVersionLabel(version: string | null | undefined): string {
  const n = normVer(version);
  return !n ? "" : /^\d/.test(n) ? `v${n}` : n;
}

export function isReleaseSemver(value: string | null | undefined): boolean {
  const n = normVer(value);
  return RELEASE_SEMVER_RE.test(n) && !n.includes("..") && n !== "0.0.0-dev";
}

const BUILD_APP = typeof __JUSTFORWARD_APP_VERSION__ === "string" ? normVer(__JUSTFORWARD_APP_VERSION__) : "";
const BUILD_AGENT = typeof __JUSTFORWARD_AGENT_VERSION__ === "string" ? normVer(__JUSTFORWARD_AGENT_VERSION__) : "";

export function resolveRuntimeVersions(env: Record<string, string | undefined>, buildApp = "", buildAgent = ""): { appVersion: string; agentVersion: string } {
  const get = (k: string) => normVer(env[k]);
  const appVersion = get("JUSTFORWARD_APP_VERSION") || get("JUSTFORWARD_VERSION") || get("JUSTFORWARD_IMAGE_VERSION") || normVer(buildApp) || "dev";
  const agentVersion = get("JUSTFORWARD_AGENT_VERSION") || normVer(buildAgent) || appVersion;
  return { appVersion, agentVersion };
}

const resolved = resolveRuntimeVersions(typeof process === "undefined" || !process?.env ? {} : process.env, BUILD_APP, BUILD_AGENT);
export const APP_VERSION: string = resolved.appVersion;
export const AGENT_VERSION: string = resolved.agentVersion;
