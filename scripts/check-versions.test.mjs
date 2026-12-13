import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { isReleaseSemver, normalizeVersion, validateVersions } from "./check-versions.mjs";

const scriptPath = fileURLToPath(new URL("./check-versions.mjs", import.meta.url));
const root = new URL("../", import.meta.url);
const read = (relativePath) => fs.readFileSync(new URL(relativePath, root), "utf8");
const cleanFixture = () => ({
  pkgVersion: JSON.parse(read("package.json")).version,
  versionsTs: read("shared/versions.ts"),
  agentMain: read("agent/main.go"),
  env: {},
});

function runCheckVersions(extraEnv = {}) {
  const env = Object.fromEntries(
    Object.entries(process.env).filter(
      ([k, v]) => v !== undefined && !k.startsWith("JUSTFORWARD_") && !k.startsWith("GITHUB_REF"),
    ),
  );
  return spawnSync(process.execPath, [scriptPath], { encoding: "utf8", env: { ...env, ...extraEnv } });
}

function makeRng(seed) {
  let s = BigInt(seed) || 1n;
  return () => {
    s ^= s >> 12n;
    s ^= (s << 25n) & 0xffffffffffffffffn;
    s ^= s >> 27n;
    return Number(((s * 0x2545f4914f6cdd1dn) >> 32n) & 0xffffffffn);
  };
}

test("behavioral: CLI dev mode, injected release semver, GitHub tag ref, and agent fallback", () => {
  const dev = runCheckVersions();
  assert.equal(dev.status, 0, dev.stderr || dev.stdout);
  assert.match(dev.stdout, /versions ok: panel=dev agent=dev/);

  const rel = runCheckVersions({
    JUSTFORWARD_VERSION: "1.2.3-rc.1",
    JUSTFORWARD_AGENT_VERSION: "1.2.4-rc.1",
    JUSTFORWARD_RELEASE_TAG: "v1.2.3-rc.1",
  });
  assert.equal(rel.status, 0, rel.stderr || rel.stdout);
  assert.match(rel.stdout, /versions ok: panel=1\.2\.3-rc\.1 agent=1\.2\.4-rc\.1 tag=v1\.2\.3-rc\.1/);

  const ghRef = runCheckVersions({ GITHUB_REF: "refs/tags/v2.5.0" });
  assert.equal(ghRef.status, 0, ghRef.stderr || ghRef.stdout);
  assert.match(ghRef.stdout, /versions ok: panel=2\.5\.0 agent=2\.5\.0 tag=v2\.5\.0/);

  const ghType = runCheckVersions({ GITHUB_REF_TYPE: "tag", GITHUB_REF_NAME: "v3.1.4-beta.2" });
  assert.equal(ghType.status, 0, ghType.stderr || ghType.stdout);
  assert.match(ghType.stdout, /versions ok: panel=3\.1\.4-beta\.2 agent=3\.1\.4-beta\.2 tag=v3\.1\.4-beta\.2/);
});

test("safety: rejects hardcoded source semver, placeholders, conflicts, and adversarial env/tags", () => {
  const clean = cleanFixture();
  assert.equal(validateVersions(clean).ok, true);

  for (const [label, patch, pattern] of [
    ["pkg semver", { pkgVersion: "1.0.0" }, /package\.json/],
    ["agent semver", { agentMain: 'package main\nvar Version = "1.0.0"\n' }, /agent\/main\.go/],
    ["versions literal", { versionsTs: 'export const APP_VERSION = "1.0.0";' }, /shared\/versions\.ts/],
    ["missing inject", { versionsTs: 'export const APP_VERSION = "dev";' }, /__JUSTFORWARD_APP_VERSION__/],
    ["missing dev", { versionsTs: "__JUSTFORWARD_APP_VERSION__ __JUSTFORWARD_AGENT_VERSION__" }, /default to "dev"/],
    ["conflict env", { env: { JUSTFORWARD_APP_VERSION: "1.0.0", JUSTFORWARD_VERSION: "2.0.0" } }, /conflicts/],
    ["dev placeholder", { env: { JUSTFORWARD_VERSION: "0.0.0-dev" } }, /JUSTFORWARD_VERSION/],
    ["double-v", { env: { JUSTFORWARD_VERSION: "vv1.2.3" } }, /JUSTFORWARD_VERSION/],
    ["double-dot", { env: { JUSTFORWARD_VERSION: "1.2.3-rc..1" } }, /JUSTFORWARD_VERSION/],
    ["shell inject", { env: { JUSTFORWARD_VERSION: "1.2.3;rm -rf /" } }, /JUSTFORWARD_VERSION/],
    ["bad agent", { env: { JUSTFORWARD_VERSION: "1.2.3", JUSTFORWARD_AGENT_VERSION: "bad_agent" } }, /JUSTFORWARD_AGENT_VERSION/],
    ["tag no-v", { env: { JUSTFORWARD_RELEASE_TAG: "1.2.3" } }, /release tag/],
    ["tag mismatch", { env: { JUSTFORWARD_VERSION: "1.2.3-rc.1", JUSTFORWARD_RELEASE_TAG: "v9.9.9" } }, /does not match/],
  ]) {
    const res = validateVersions({ ...clean, ...patch });
    assert.equal(res.ok, false, `expected failure for ${label}`);
    assert.match(res.errors.join("\n"), pattern, `unexpected error for ${label}`);
  }
});

test("property: randomized semver normalization, acceptance, and corruption rejection (200 trials)", () => {
  const rng = makeRng(0x5e37c0de9a11n);
  const clean = cleanFixture();
  const tags = ["rc", "beta", "alpha", "pre", "justforward"];

  for (let i = 0; i < 200; i++) {
    const major = rng() % 50;
    const minor = rng() % 50;
    const patch = rng() % 100;
    const hasPre = (rng() & 1) === 1;
    const pre = hasPre ? `-${tags[rng() % tags.length]}.${(rng() % 20) + 1}` : "";
    const semver = `${major}.${minor}.${patch}${pre}`;
    const prefixed = (rng() & 1) ? `v${semver}` : `V${semver}`;

    // Idempotence & prefix invariance
    assert.equal(normalizeVersion(prefixed), semver);
    assert.equal(normalizeVersion(normalizeVersion(`  ${prefixed}  `)), semver);
    assert.equal(isReleaseSemver(prefixed), true, `valid semver rejected: ${prefixed}`);

    // Matching tag + env always accepted
    const okRes = validateVersions({
      ...clean,
      env: { JUSTFORWARD_VERSION: prefixed, JUSTFORWARD_RELEASE_TAG: `v${semver}` },
    });
    assert.equal(okRes.ok, true, `valid release rejected: ${okRes.errors.join("; ")}`);
    assert.equal(okRes.panelVersion, semver);
    assert.equal(okRes.agentVersion, semver);

    // Corrupted forms always rejected
    const badCandidates = [
      `vv${semver}`,
      `${major}.${minor}`,
      `${semver}..1`,
      `${semver}+bad`,
      `${major}.\n${minor}.${patch}`,
    ];
    const bad = badCandidates[i % badCandidates.length];
    assert.equal(isReleaseSemver(bad), false, `corrupt semver accepted: ${bad}`);
    assert.equal(
      validateVersions({ ...clean, env: { JUSTFORWARD_VERSION: bad } }).ok,
      false,
      `corrupt env accepted: ${bad}`,
    );

    // Mismatched tag always rejected
    const otherTag = `v${major}.${minor}.${patch + 1}${pre}`;
    assert.equal(
      validateVersions({ ...clean, env: { JUSTFORWARD_VERSION: semver, JUSTFORWARD_RELEASE_TAG: otherTag } }).ok,
      false,
      `mismatched tag accepted: ${semver} vs ${otherTag}`,
    );
  }
});
