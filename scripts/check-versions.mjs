import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SEMVER_PATTERN = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;

export function normalizeVersion(value) {
  return String(value ?? "").trim().replace(/^v/i, "").trim();
}

export function isReleaseSemver(value) {
  const normalized = normalizeVersion(value);
  return SEMVER_PATTERN.test(normalized)
    && !normalized.includes("..")
    && normalized !== "0.0.0-dev";
}

export function validateVersions({ pkgVersion, versionsTs, agentMain, env = process.env }) {
  const errors = [];

  if (pkgVersion !== "0.0.0-dev") {
    errors.push(`package.json version must be "0.0.0-dev" (found ${pkgVersion || "(missing)"}); release versions are injected at build time`);
  }
  const agentMainVersion = agentMain.match(/var Version\s*=\s*"([^"]+)"/)?.[1];
  if (agentMainVersion !== "dev") {
    errors.push(`agent/main.go default Version must be "dev" (found ${agentMainVersion || "(missing)"})`);
  }
  if (/export\s+const\s+(APP_VERSION|AGENT_VERSION)\s*=\s*["']v?\d+\.\d+\.\d+/.test(versionsTs)) {
    errors.push("shared/versions.ts must not hardcode a release semver literal for APP_VERSION or AGENT_VERSION");
  }
  for (const [, literal] of versionsTs.matchAll(/["']([^"'\n]+)["']/g)) {
    if (isReleaseSemver(literal)) errors.push(`shared/versions.ts must not hardcode release semver literal "${literal}"`);
  }
  if (!/__JUSTFORWARD_APP_VERSION__/.test(versionsTs) || !/__JUSTFORWARD_AGENT_VERSION__/.test(versionsTs)) {
    errors.push("shared/versions.ts must support build-time __JUSTFORWARD_APP_VERSION__ and __JUSTFORWARD_AGENT_VERSION__ injection");
  }
  if (!/["']dev["']/.test(versionsTs)) errors.push('shared/versions.ts must default to "dev"');

  const rawEnv = (k) => String(env[k] || "").trim();
  const [rawApp, rawVer, rawAgent] = [rawEnv("JUSTFORWARD_APP_VERSION"), rawEnv("JUSTFORWARD_VERSION"), rawEnv("JUSTFORWARD_AGENT_VERSION")];
  const [normApp, normVer, normAgent] = [rawApp, rawVer, rawAgent].map((v) => (v ? normalizeVersion(v) : ""));
  const releaseTag = String(
    env.JUSTFORWARD_RELEASE_TAG
    || (env.GITHUB_REF_TYPE === "tag" ? env.GITHUB_REF_NAME : "")
    || (env.GITHUB_REF?.startsWith("refs/tags/") ? env.GITHUB_REF.slice("refs/tags/".length) : "")
    || "",
  ).trim();

  for (const [label, raw] of [
    ["JUSTFORWARD_APP_VERSION", rawApp],
    ["JUSTFORWARD_VERSION", rawVer],
    ["JUSTFORWARD_AGENT_VERSION", rawAgent],
  ]) {
    if (raw && !isReleaseSemver(raw)) errors.push(`${label} "${raw}" must use semver x.y.z[-prerelease] format`);
  }
  if (normApp && normVer && normApp !== normVer) {
    errors.push(`JUSTFORWARD_APP_VERSION (${normApp}) conflicts with JUSTFORWARD_VERSION (${normVer})`);
  }

  const injectedPanel = normApp || normVer;
  let normalizedTagVersion = "";
  if (releaseTag) {
    normalizedTagVersion = normalizeVersion(releaseTag);
    if (!releaseTag.startsWith("v") || !isReleaseSemver(releaseTag)) {
      errors.push(`release tag "${releaseTag}" must use vX.Y.Z[-prerelease] semver format`);
    } else if (injectedPanel && releaseTag !== `v${injectedPanel}`) {
      errors.push(`release tag ${releaseTag} does not match panel version v${injectedPanel}`);
    }
  }

  const panelVersion = injectedPanel || normalizedTagVersion || "dev";
  return { ok: errors.length === 0, errors, panelVersion, agentVersion: normAgent || panelVersion, releaseTag };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = new URL("../", import.meta.url);
  const read = (relativePath) => fs.readFileSync(new URL(relativePath, root), "utf8");
  const pkg = JSON.parse(read("package.json"));
  const result = validateVersions({
    pkgVersion: pkg.version,
    versionsTs: read("shared/versions.ts"),
    agentMain: read("agent/main.go"),
    env: process.env,
  });

  if (!result.ok) {
    console.error(result.errors.map((line) => `- ${line}`).join("\n"));
    process.exit(1);
  }

  console.log(
    `versions ok: panel=${result.panelVersion} agent=${result.agentVersion}${result.releaseTag ? ` tag=${result.releaseTag}` : ""}`,
  );
}
