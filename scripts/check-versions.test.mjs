import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { isReleaseSemver, normalizeVersion, validateVersions } from "./check-versions.mjs";

const scriptPath = fileURLToPath(new URL("./check-versions.mjs", import.meta.url)), root = new URL("../", import.meta.url);
const read = (p) => fs.readFileSync(new URL(p, root), "utf8");
const cleanFixture = () => ({ pkgVersion: JSON.parse(read("package.json")).version, versionsTs: read("shared/versions.ts"), agentMain: read("agent/main.go"), env: {} });
const runCheckVersions = (extra = {}) => spawnSync(process.execPath, [scriptPath], {
  encoding: "utf8",
  env: { ...Object.fromEntries(Object.entries(process.env).filter(([k, v]) => v !== undefined && !k.startsWith("JUSTFORWARD_") && !k.startsWith("GITHUB_REF"))), ...extra },
});
const makeRng = (seed) => {
  let s = BigInt(seed) || 1n;
  return () => { s ^= s >> 12n; s ^= (s << 25n) & 0xffffffffffffffffn; s ^= s >> 27n; return Number(((s * 0x2545f4914f6cdd1dn) >> 32n) & 0xffffffffn); };
};

test("behavioral: CLI dev mode, injected release semver, GitHub tag ref, and agent fallback", () => {
  for (const [env, re] of [
    [{}, /versions ok: panel=dev agent=dev/],
    [{ JUSTFORWARD_VERSION: "1.2.3-rc.1", JUSTFORWARD_AGENT_VERSION: "1.2.4-rc.1", JUSTFORWARD_RELEASE_TAG: "v1.2.3-rc.1" }, /versions ok: panel=1\.2\.3-rc\.1 agent=1\.2\.4-rc\.1 tag=v1\.2\.3-rc\.1/],
    [{ GITHUB_REF: "refs/tags/v2.5.0" }, /versions ok: panel=2\.5\.0 agent=2\.5\.0 tag=v2\.5\.0/],
    [{ GITHUB_REF_TYPE: "tag", GITHUB_REF_NAME: "v3.1.4-beta.2" }, /versions ok: panel=3\.1\.4-beta\.2 agent=3\.1\.4-beta\.2 tag=v3\.1\.4-beta\.2/],
  ]) {
    const r = runCheckVersions(env);
    assert.equal(r.status, 0, r.stderr || r.stdout); assert.match(r.stdout, re);
  }
});

test("safety: rejects hardcoded source semver, placeholders, conflicts, and adversarial env/tags", () => {
  const clean = cleanFixture();
  assert.equal(validateVersions(clean).ok, true);
  for (const [label, patch, re] of [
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
    assert.equal(res.ok, false, `expected failure for ${label}`); assert.match(res.errors.join("\n"), re, `unexpected error for ${label}`);
  }
});

test("property: randomized semver normalization, acceptance, and corruption rejection (200 trials)", () => {
  const rng = makeRng(0x5e37c0de9a11n), clean = cleanFixture(), tags = ["rc", "beta", "alpha", "pre", "justforward"];
  for (let i = 0; i < 200; i++) {
    const maj = rng() % 50, min = rng() % 50, pat = rng() % 100;
    const pre = (rng() & 1) ? `-${tags[rng() % tags.length]}.${(rng() % 20) + 1}` : "";
    const semver = `${maj}.${min}.${pat}${pre}`, prefixed = `${(rng() & 1) ? "v" : "V"}${semver}`;
    assert.equal(normalizeVersion(prefixed), semver);
    assert.equal(normalizeVersion(normalizeVersion(`  ${prefixed}  `)), semver);
    assert.equal(isReleaseSemver(prefixed), true, `valid semver rejected: ${prefixed}`);
    const okRes = validateVersions({ ...clean, env: { JUSTFORWARD_VERSION: prefixed, JUSTFORWARD_RELEASE_TAG: `v${semver}` } });
    assert.equal(okRes.ok, true, `valid release rejected: ${okRes.errors.join("; ")}`);
    assert.equal(okRes.panelVersion, semver); assert.equal(okRes.agentVersion, semver);
    const bad = [`vv${semver}`, `${maj}.${min}`, `${semver}..1`, `${semver}+bad`, `${maj}.\n${min}.${pat}`][i % 5];
    assert.equal(isReleaseSemver(bad), false, `corrupt semver accepted: ${bad}`);
    assert.equal(validateVersions({ ...clean, env: { JUSTFORWARD_VERSION: bad } }).ok, false, `corrupt env accepted: ${bad}`);
    assert.equal(validateVersions({ ...clean, env: { JUSTFORWARD_VERSION: semver, JUSTFORWARD_RELEASE_TAG: `v${maj}.${min}.${pat + 1}${pre}` } }).ok, false);
  }
});
