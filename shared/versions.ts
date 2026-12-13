declare const __JUSTFORWARD_APP_VERSION__: string | undefined;
declare const __JUSTFORWARD_AGENT_VERSION__: string | undefined;

const RELEASE_SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const normVer = (value: string | null | undefined) => String(value ?? "").trim().replace(/^v/i, "").trim();
const envVer = (key: string) => (typeof process === "undefined" || !process?.env ? "" : normVer(process.env[key]));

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

export const APP_VERSION: string = envVer("JUSTFORWARD_APP_VERSION") || envVer("JUSTFORWARD_VERSION") || envVer("JUSTFORWARD_IMAGE_VERSION") || BUILD_APP || "dev";
export const AGENT_VERSION: string = envVer("JUSTFORWARD_AGENT_VERSION") || BUILD_AGENT || APP_VERSION;
export const PANEL_AGENT_COMPATIBILITY_LIMIT = 5;
export const PANEL_AGENT_COMPATIBILITY: ReadonlyArray<{ readonly panelVersion: string; readonly agentVersion: string }> =
  isReleaseSemver(APP_VERSION) && isReleaseSemver(AGENT_VERSION) ? [{ panelVersion: APP_VERSION, agentVersion: AGENT_VERSION }] : [];
