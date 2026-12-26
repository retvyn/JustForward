import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
export const normalizeVersion = (v) => String(v ?? "").trim().replace(/^v/i, "").trim();
export const isReleaseSemver = (v) => { const n = normalizeVersion(v); return SEMVER_RE.test(n) && !n.includes("..") && n !== "0.0.0-dev"; };

export function validateVersions({ pkgVersion, versionsTs, agentMain, env = process.env }) {
  const errors = [];
  if (pkgVersion !== "0.0.0-dev") errors.push(`package.json version must be "0.0.0-dev" (found ${pkgVersion || "(missing)"}); release versions are injected at build time`);
  const agentMainVersion = agentMain.match(/var Version\s*=\s*"([^"]+)"/)?.[1];
  if (agentMainVersion !== "dev") errors.push(`agent/main.go default Version must be "dev" (found ${agentMainVersion || "(missing)"})`);
  if (/export\s+const\s+(APP_VERSION|AGENT_VERSION)\s*=\s*["']v?\d+\.\d+\.\d+/.test(versionsTs)) errors.push("shared/versions.ts must not hardcode a release semver literal for APP_VERSION or AGENT_VERSION");
  for (const [, lit] of versionsTs.matchAll(/["']([^"'\n]+)["']/g)) if (isReleaseSemver(lit)) errors.push(`shared/versions.ts must not hardcode release semver literal "${lit}"`);
  if (!/__JUSTFORWARD_APP_VERSION__/.test(versionsTs) || !/__JUSTFORWARD_AGENT_VERSION__/.test(versionsTs)) errors.push("shared/versions.ts must support build-time __JUSTFORWARD_APP_VERSION__ and __JUSTFORWARD_AGENT_VERSION__ injection");
  if (!/["']dev["']/.test(versionsTs)) errors.push('shared/versions.ts must default to "dev"');

  const rawEnv = (k) => String(env[k] || "").trim();
  const [rawApp, rawVer, rawAgent] = ["JUSTFORWARD_APP_VERSION", "JUSTFORWARD_VERSION", "JUSTFORWARD_AGENT_VERSION"].map(rawEnv);
  const [normApp, normVer, normAgent] = [rawApp, rawVer, rawAgent].map((v) => (v ? normalizeVersion(v) : ""));
  const releaseTag = String(env.JUSTFORWARD_RELEASE_TAG || (env.GITHUB_REF_TYPE === "tag" ? env.GITHUB_REF_NAME : "") || (env.GITHUB_REF?.startsWith("refs/tags/") ? env.GITHUB_REF.slice(10) : "") || "").trim();

  for (const [k, raw] of [["JUSTFORWARD_APP_VERSION", rawApp], ["JUSTFORWARD_VERSION", rawVer], ["JUSTFORWARD_AGENT_VERSION", rawAgent]]) {
    if (raw && !isReleaseSemver(raw)) errors.push(`${k} "${raw}" must use semver x.y.z[-prerelease] format`);
  }
  if (normApp && normVer && normApp !== normVer) errors.push(`JUSTFORWARD_APP_VERSION (${normApp}) conflicts with JUSTFORWARD_VERSION (${normVer})`);

  const injectedPanel = normApp || normVer;
  let normTag = "";
  if (releaseTag) {
    normTag = normalizeVersion(releaseTag);
    if (!releaseTag.startsWith("v") || !isReleaseSemver(releaseTag)) errors.push(`release tag "${releaseTag}" must use vX.Y.Z[-prerelease] semver format`);
    else if (injectedPanel && releaseTag !== `v${injectedPanel}`) errors.push(`release tag ${releaseTag} does not match panel version v${injectedPanel}`);
  }
  const panelVersion = injectedPanel || normTag || "dev";
  return { ok: errors.length === 0, errors, panelVersion, agentVersion: normAgent || panelVersion, releaseTag };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = new URL("../", import.meta.url), read = (p) => fs.readFileSync(new URL(p, root), "utf8");
  const res = validateVersions({ pkgVersion: JSON.parse(read("package.json")).version, versionsTs: read("shared/versions.ts"), agentMain: read("agent/main.go"), env: process.env });
  if (!res.ok) { console.error(res.errors.map((l) => `- ${l}`).join("\n")); process.exit(1); }
  console.log(`versions ok: panel=${res.panelVersion} agent=${res.agentVersion}${res.releaseTag ? ` tag=${res.releaseTag}` : ""}`);
}
