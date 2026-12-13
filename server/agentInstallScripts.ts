import fs from "node:fs";
import { AGENT_VERSION, isReleaseSemver } from "../shared/versions";
import { JUSTFORWARD_REALM_VERSION, JUSTFORWARD_RUNTIME_VERSION } from "../shared/runtimeBuild";

declare const __JUSTFORWARD_INSTALL_AGENT_SH__: string | undefined;
export type AgentInstallScriptOptions = { defaultToken?: string | null; releaseVersion?: string | null };

const START_MARKER = "# --- BEGIN JUSTFORWARD PANEL DEFAULTS ---", END_MARKER = "# --- END JUSTFORWARD PANEL DEFAULTS ---";
let cachedTemplate: string | null = null;
const shellQuote = (v: string) => `'${String(v).replace(/'/g, "'\\''")}'`;
const normVer = (v: string | null | undefined) => String(v || "").trim().replace(/^v/i, "").trim();

export function generateInstallScript(defaultPanelUrl: string, options: AgentInstallScriptOptions = {}): string {
  const cand = normVer(options.releaseVersion !== undefined ? options.releaseVersion : AGENT_VERSION);
  const rel = isReleaseSemver(cand) ? cand : "";
  const m = rel.match(/^(\d+)\.(\d+)\.(\d+)$/), patch = m ? Number(m[3]) : 0;
  const fallback = m && Number.isSafeInteger(patch) && patch > 0 ? `${m[1]}.${m[2]}.${patch - 1}` : "";
  const tpl = typeof __JUSTFORWARD_INSTALL_AGENT_SH__ === "string" && __JUSTFORWARD_INSTALL_AGENT_SH__.length > 0
    ? __JUSTFORWARD_INSTALL_AGENT_SH__
    : (cachedTemplate ??= fs.readFileSync(new URL("../scripts/install-agent.sh", import.meta.url), "utf8").replace(/\r\n/g, "\n"));
  const sIdx = tpl.indexOf(START_MARKER), eIdx = sIdx >= 0 ? tpl.indexOf(END_MARKER, sIdx) : -1;
  if (sIdx < 0 || eIdx < 0) throw new Error("Canonical scripts/install-agent.sh is missing panel defaults markers");
  const block = [
    START_MARKER, `PANEL_URL_DEFAULT=${shellQuote(defaultPanelUrl)}`, `TOKEN_DEFAULT=${shellQuote(String(options.defaultToken || "").trim())}`,
    `RELEASE_VERSION="\${JUSTFORWARD_AGENT_RELEASE_VERSION:-${rel}}"`,
    ...(rel ? [fallback ? `FALLBACK_RELEASE_VERSION="\${FALLBACK_RELEASE_VERSION:-${fallback}}"` : 'FALLBACK_RELEASE_VERSION="${FALLBACK_RELEASE_VERSION:-}"'] : []),
    `RUNTIME_VERSION="\${JUSTFORWARD_RUNTIME_VERSION:-${JUSTFORWARD_RUNTIME_VERSION}}"`,
    `REALM_VERSION="\${JUSTFORWARD_REALM_VERSION:-${JUSTFORWARD_REALM_VERSION}}"`, END_MARKER,
  ].join("\n");
  return tpl.slice(0, sIdx) + block + tpl.slice(eIdx + END_MARKER.length);
}
