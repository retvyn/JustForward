#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function walkFiles(dir, exts, skip = new Set(["node_modules", "dist", "target", ".git", ".dev", ".cache"])) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (skip.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkFiles(full, exts, skip));
    else if (exts.some((ext) => entry.name.endsWith(ext))) out.push(full);
  }
  return out.sort();
}

const NODE_BUILTINS = new Set([
  "assert", "async_hooks", "buffer", "child_process", "cluster", "crypto", "dgram",
  "dns", "events", "fs", "http", "http2", "https", "inspector", "net", "os", "path",
  "perf_hooks", "process", "querystring", "readline", "stream", "string_decoder",
  "timers", "tls", "tty", "url", "util", "v8", "vm", "worker_threads", "zlib",
]);

function extractImports(src) {
  const results = [];
  const re = /^\s*import\s+(type\s+)?(?:[\s\S]*?\s+from\s+)?["']([^"']+)["']/gm;
  let m;
  while ((m = re.exec(src)) !== null) {
    results.push({ typeOnly: Boolean(m[1]), spec: m[2] });
  }
  return results;
}

const errors = [];

// 1. Import boundaries: client/src (prod) must not import server/ values or Node builtins
for (const file of walkFiles(path.join(rootDir, "client", "src"), [".ts", ".tsx"])) {
  const rel = path.relative(rootDir, file).replace(/\\/g, "/");
  if (rel.includes("/verification/")) continue;
  const src = fs.readFileSync(file, "utf8");
  for (const imp of extractImports(src)) {
    if (imp.spec.startsWith("node:") || NODE_BUILTINS.has(imp.spec.split("/")[0])) {
      errors.push(`[import-boundary] ${rel}: browser code imports Node builtin "${imp.spec}"`);
    }
    if (!imp.typeOnly && /(?:^|\/)server(?:\/|$)/.test(imp.spec)) {
      errors.push(`[import-boundary] ${rel}: browser code has runtime import from server "${imp.spec}" (must use "import type")`);
    }
  }
}

// 2. Import boundaries: shared/ (prod) must not import server/, client/, drizzle/, or Node builtins
for (const file of walkFiles(path.join(rootDir, "shared"), [".ts"])) {
  const rel = path.relative(rootDir, file).replace(/\\/g, "/");
  if (rel.endsWith(".test.ts")) continue;
  const src = fs.readFileSync(file, "utf8");
  for (const imp of extractImports(src)) {
    if (imp.spec.startsWith("node:") || NODE_BUILTINS.has(imp.spec.split("/")[0])) {
      errors.push(`[import-boundary] ${rel}: shared code imports Node builtin "${imp.spec}"`);
    }
    if (/(?:^|\/)(?:server|client|drizzle)(?:\/|$)/.test(imp.spec)) {
      errors.push(`[import-boundary] ${rel}: shared code imports forbidden layer "${imp.spec}"`);
    }
  }
}

// 3. Import boundaries: server/ must not import client/src
for (const file of walkFiles(path.join(rootDir, "server"), [".ts"])) {
  const rel = path.relative(rootDir, file).replace(/\\/g, "/");
  const src = fs.readFileSync(file, "utf8");
  for (const imp of extractImports(src)) {
    if (/(?:^|\/)client\/src(?:\/|$)/.test(imp.spec)) {
      errors.push(`[import-boundary] ${rel}: server code imports client/src "${imp.spec}"`);
    }
  }
}

// 4. Orphaned eslint-disable comments (ESLint is not installed)
for (const dir of ["client/src", "server", "shared", "drizzle"]) {
  for (const file of walkFiles(path.join(rootDir, dir), [".ts", ".tsx"])) {
    const rel = path.relative(rootDir, file).replace(/\\/g, "/");
    const src = fs.readFileSync(file, "utf8");
    if (/eslint-disable/.test(src)) {
      errors.push(`[dead-directive] ${rel}: orphaned eslint-disable comment (ESLint is not configured)`);
    }
  }
}

// 5. package.json: no exact-duplicate test:* commands
{
  const pkg = JSON.parse(fs.readFileSync(path.join(rootDir, "package.json"), "utf8"));
  const seen = new Map();
  for (const [name, cmd] of Object.entries(pkg.scripts || {})) {
    if (!name.startsWith("test")) continue;
    if (seen.has(cmd)) {
      errors.push(`[duplicate-script] package.json scripts "${name}" and "${seen.get(cmd)}" execute identical command`);
    } else {
      seen.set(cmd, name);
    }
  }
}

// 6. shared/runtimeBuild.ts <-> scripts/install-agent.sh <-> docs/guide/env-vars.md version pin parity
{
  const runtimeBuildSrc = fs.readFileSync(path.join(rootDir, "shared", "runtimeBuild.ts"), "utf8");
  const installSrc = fs.readFileSync(path.join(rootDir, "scripts", "install-agent.sh"), "utf8");
  const envVarsDocSrc = fs.readFileSync(path.join(rootDir, "docs", "guide", "env-vars.md"), "utf8");
  const rtVer = runtimeBuildSrc.match(/JUSTFORWARD_RUNTIME_VERSION\s*=\s*"([^"]+)"/)?.[1];
  const realmVer = runtimeBuildSrc.match(/JUSTFORWARD_REALM_VERSION\s*=\s*"([^"]+)"/)?.[1];
  const installRtVer = installSrc.match(/RUNTIME_VERSION="\$\{JUSTFORWARD_RUNTIME_VERSION:-([^}]+)\}"/)?.[1];
  const installRealmVer = installSrc.match(/REALM_VERSION="\$\{JUSTFORWARD_REALM_VERSION:-([^}]+)\}"/)?.[1];
  const selfCheckRtVer = installSrc.match(/justforward-runtime \$\{RUNTIME_VERSION:-([^}]+)\} \(/)?.[1];
  const selfCheckRealmVer = installSrc.match(/justforward-realm \$\{REALM_VERSION:-([^}]+)\} /)?.[1];
  const fallbackRealmVer = installSrc.match(/JUSTFORWARD_REALM_VERSION="\$\{JUSTFORWARD_REALM_VERSION:-\$\{REALM_VERSION:-([^}]+)\}\}"/)?.[1];
  if (!rtVer || rtVer !== installRtVer) {
    errors.push(`[version-pin-drift] JUSTFORWARD_RUNTIME_VERSION mismatch: shared/runtimeBuild.ts="${rtVer}" vs scripts/install-agent.sh="${installRtVer}"`);
  }
  if (rtVer && selfCheckRtVer !== rtVer) {
    errors.push(`[version-pin-drift] runtime_self_check fallback mismatch: shared/runtimeBuild.ts="${rtVer}" vs scripts/install-agent.sh="${selfCheckRtVer}"`);
  }
  if (rtVer && !envVarsDocSrc.includes(`\`${rtVer}\``)) {
    errors.push(`[version-pin-drift] docs/guide/env-vars.md does not cite JUSTFORWARD_RUNTIME_VERSION="${rtVer}"`);
  }
  if (!realmVer || realmVer !== installRealmVer) {
    errors.push(`[version-pin-drift] JUSTFORWARD_REALM_VERSION mismatch: shared/runtimeBuild.ts="${realmVer}" vs scripts/install-agent.sh="${installRealmVer}"`);
  }
  if (realmVer && selfCheckRealmVer !== realmVer) {
    errors.push(`[version-pin-drift] realm_self_check fallback mismatch: shared/runtimeBuild.ts="${realmVer}" vs scripts/install-agent.sh="${selfCheckRealmVer}"`);
  }
  if (realmVer && fallbackRealmVer && fallbackRealmVer !== realmVer) {
    errors.push(`[version-pin-drift] JUSTFORWARD_REALM_VERSION inner fallback mismatch: shared/runtimeBuild.ts="${realmVer}" vs scripts/install-agent.sh="${fallbackRealmVer}"`);
  }
  if (realmVer && !envVarsDocSrc.includes(`\`${realmVer}\``)) {
    errors.push(`[version-pin-drift] docs/guide/env-vars.md does not cite JUSTFORWARD_REALM_VERSION="${realmVer}"`);
  }
  const realmLockPath = path.join(rootDir, "scripts", "realm-patches", "Cargo.lock");
  if (!fs.existsSync(realmLockPath)) {
    errors.push(`[reproducibility] missing pinned scripts/realm-patches/Cargo.lock`);
  } else if (realmVer) {
    const lockSrc = fs.readFileSync(realmLockPath, "utf8");
    if (!new RegExp(`name = "realm"\\r?\\nversion = "${realmVer.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"`).test(lockSrc)) {
      errors.push(`[version-pin-drift] scripts/realm-patches/Cargo.lock realm version does not match JUSTFORWARD_REALM_VERSION="${realmVer}"`);
    }
  }
}

// 7. drizzle/schema.ts <-> server/dbSchema.ts table & column parity
{
  const drizzleSrc = fs.readFileSync(path.join(rootDir, "drizzle", "schema.ts"), "utf8");
  const dbSchemaSrc = fs.readFileSync(path.join(rootDir, "server", "dbSchema.ts"), "utf8");

  const drizzleTables = new Map();
  const tableRe = /export\s+const\s+\w+\s*=\s*table\(\s*"([^"]+)"\s*,\s*\{([\s\S]*?)\}\s*\)\s*;/g;
  let m;
  while ((m = tableRe.exec(drizzleSrc)) !== null) {
    const tName = m[1];
    const body = m[2];
    const cols = new Set();
    for (const cm of body.matchAll(/(?:^|[,{\s])([a-zA-Z_]\w*)\s*:\s*(?:serial|text|longtext|varchar|int|real|boolean|bigint|epoch)\(/g)) {
      cols.add(cm[1]);
    }
    drizzleTables.set(tName, cols);
  }

  const dslTables = new Map();
  const dslRe = /tbl\(\s*"([^"]+)"\s*,\s*"((?:[^"\\]|\\.)*)"/g;
  while ((m = dslRe.exec(dbSchemaSrc)) !== null) {
    const tName = m[1];
    const spec = m[2];
    const cols = new Set();
    for (const part of spec.split(",")) {
      const colName = part.split(":")[0]?.trim();
      if (colName) cols.add(colName);
    }
    dslTables.set(tName, cols);
  }

  assert.ok(drizzleTables.size >= 30, `Expected >= 30 drizzle tables, parsed ${drizzleTables.size}`);
  for (const [tName, dCols] of drizzleTables) {
    if (!dslTables.has(tName)) {
      errors.push(`[schema-drift] Table "${tName}" exists in drizzle/schema.ts but missing from server/dbSchema.ts`);
      continue;
    }
    const sCols = dslTables.get(tName);
    for (const col of dCols) {
      if (!sCols.has(col)) errors.push(`[schema-drift] Column "${tName}.${col}" exists in drizzle/schema.ts but missing from server/dbSchema.ts`);
    }
    for (const col of sCols) {
      if (!dCols.has(col)) errors.push(`[schema-drift] Column "${tName}.${col}" exists in server/dbSchema.ts but missing from drizzle/schema.ts`);
    }
  }
  for (const tName of dslTables.keys()) {
    if (!drizzleTables.has(tName)) {
      errors.push(`[schema-drift] Table "${tName}" exists in server/dbSchema.ts but missing from drizzle/schema.ts`);
    }
  }
}

// 8. formal/INVARIANTS.md, formal/inv_*.smt2, and formal/tla/*.tla cited source files must exist
{
  const formalDir = path.join(rootDir, "formal");
  const tlaDir = path.join(formalDir, "tla");
  const formalFiles = [
    path.join(formalDir, "INVARIANTS.md"),
    ...fs.readdirSync(formalDir).filter((f) => f.endsWith(".smt2")).sort().map((f) => path.join(formalDir, f)),
    ...(fs.existsSync(tlaDir) ? fs.readdirSync(tlaDir).filter((f) => f.endsWith(".tla")).sort().map((f) => path.join(tlaDir, f)) : []),
  ];
  const pathRe = /\b((?:server|shared|agent|client|dataplane|drizzle|scripts)\/[A-Za-z0-9_./-]+\.(?:ts|tsx|go|rs|sh|mjs))\b/g;
  for (const file of formalFiles) {
    const rel = path.relative(rootDir, file).replace(/\\/g, "/");
    const src = fs.readFileSync(file, "utf8");
    let m;
    while ((m = pathRe.exec(src)) !== null) {
      const target = m[1];
      if (!fs.existsSync(path.join(rootDir, target))) {
        errors.push(`[formal-ref-drift] ${rel} cites nonexistent file "${target}"`);
      }
    }
  }
}

// 9. Rust dataplane/src/ safety invariants (no prod .unwrap() under panic="abort", // SAFETY: on unsafe blocks)
{
  for (const file of walkFiles(path.join(rootDir, "dataplane", "src"), [".rs"])) {
    const rel = path.relative(rootDir, file).replace(/\\/g, "/");
    if (rel.endsWith("tests.rs")) continue;
    const lines = fs.readFileSync(file, "utf8").split("\n");
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      if (trimmed.startsWith("//")) continue;
      if (/\.unwrap\s*\(\s*\)/.test(line)) {
        errors.push(`[rust-safety] ${rel}:${i + 1}: production .unwrap() forbidden under panic="abort"`);
      }
      if (/\.expect\s*\(/.test(line)) {
        errors.push(`[rust-safety] ${rel}:${i + 1}: production .expect() forbidden under panic="abort"`);
      }
      if (/\bunsafe\s*\{/.test(line)) {
        const prev = lines.slice(Math.max(0, i - 3), i + 1).join("\n");
        if (!/\/\/\s*SAFETY:/.test(prev)) {
          errors.push(`[rust-safety] ${rel}:${i + 1}: unsafe block missing "// SAFETY:" invariant comment`);
        }
      }
    }
  }
}

if (errors.length > 0) {
  console.error(`Repo hygiene check FAILED (${errors.length} issue${errors.length === 1 ? "" : "s"}):`);
  for (const err of errors) console.error(`  - ${err}`);
  process.exit(1);
}

console.log("repo hygiene ok: import boundaries, schema parity, version pins, formal refs, Rust safety, and scripts verified.");
