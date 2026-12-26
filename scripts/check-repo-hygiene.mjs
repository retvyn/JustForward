#!/usr/bin/env node
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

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
  "perf_hooks", "process", "querystring", "readline", "sqlite", "stream", "string_decoder",
  "timers", "tls", "tty", "url", "util", "v8", "vm", "worker_threads", "zlib",
]);

function stripCommentsForScan(src) {
  return src.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " ")).replace(/\/\/[^\n]*/g, "");
}

function extractImports(src) {
  const clean = stripCommentsForScan(src);
  const results = [];
  const staticRe = /(?:^|[;\n])\s*(?:import|export)\s+(type\s+)?(?:[\s\S]*?\s+from\s+)?["']([^"']+)["']/gm;
  let m;
  while ((m = staticRe.exec(clean)) !== null) {
    results.push({ typeOnly: Boolean(m[1]), spec: m[2] });
  }
  const dynamicRe = /\bimport\s*\(\s*["']([^"']+)["']\s*\)/g;
  while ((m = dynamicRe.exec(clean)) !== null) {
    results.push({ typeOnly: false, spec: m[1] });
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

// 4. Dead/unsafe directives: ban eslint-disable and @ts-ignore; require justification on @ts-expect-error
for (const dir of ["client/src", "server", "shared", "drizzle"]) {
  for (const file of walkFiles(path.join(rootDir, dir), [".ts", ".tsx"])) {
    const rel = path.relative(rootDir, file).replace(/\\/g, "/");
    const lines = fs.readFileSync(file, "utf8").split("\n");
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/eslint-disable/.test(line)) {
        errors.push(`[dead-directive] ${rel}:${i + 1}: orphaned eslint-disable comment (ESLint is not configured)`);
      }
      if (/\/\/\s*@ts-ignore\b|\/\*\s*@ts-ignore\b/.test(line)) {
        errors.push(`[ts-directive] ${rel}:${i + 1}: @ts-ignore is forbidden (use strict types or documented @ts-expect-error)`);
      }
      const expectMatch = line.match(/@ts-expect-error(.*)$/);
      if (expectMatch && !expectMatch[1].replace(/\*\/$/, "").trim()) {
        errors.push(`[ts-directive] ${rel}:${i + 1}: @ts-expect-error requires an inline justification`);
      }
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

// 7. Runtime Drizzle schema introspection <-> server/dbSchema.ts parity, zero `: any`, proxyProtocolVersion=1, MIGRATION_TABLES===IMPORT_ORDER
{
  const drizzlePath = path.join(rootDir, "drizzle", "schema.ts");
  const drizzleSrc = fs.readFileSync(drizzlePath, "utf8");
  const dbSchemaSrc = fs.readFileSync(path.join(rootDir, "server", "dbSchema.ts"), "utf8");
  const migrationSrc = fs.readFileSync(path.join(rootDir, "server", "migration.ts"), "utf8");

  if (/:\s*any\b|\bas\s+any\b/.test(stripCommentsForScan(drizzleSrc))) {
    errors.push(`[schema-types] drizzle/schema.ts must not contain ": any" or "as any"`);
  }

  const prevDbType = process.env.DATABASE_TYPE;
  process.env.DATABASE_TYPE = "sqlite";
  let drizzleMod;
  try {
    drizzleMod = await import(pathToFileURL(drizzlePath).href);
  } finally {
    if (prevDbType === undefined) delete process.env.DATABASE_TYPE;
    else process.env.DATABASE_TYPE = prevDbType;
  }

  const NAME_SYM = Symbol.for("drizzle:Name");
  const COLS_SYM = Symbol.for("drizzle:Columns");
  const drizzleTables = new Map();
  for (const val of Object.values(drizzleMod)) {
    if (val && typeof val === "object" && typeof val[NAME_SYM] === "string" && val[COLS_SYM]) {
      drizzleTables.set(val[NAME_SYM], val[COLS_SYM]);
    }
  }

  const TYPE_MAP = { I: "id", t: "text", L: "longtext", v: "varchar", i: "int", b: "bigint", r: "real", B: "bool", e: "epoch" };
  const dslTables = new Map();
  const dslRe = /tbl\(\s*"([^"]+)"\s*,\s*"((?:[^"\\]|\\.)*)"/g;
  let m;
  while ((m = dslRe.exec(dbSchemaSrc)) !== null) {
    const tName = m[1];
    const spec = m[2].replace(/\\"/g, "\"");
    const cols = new Map();
    for (const part of spec.split(",")) {
      const tok = part.trim();
      if (!tok) continue;
      if (tok === "id") {
        cols.set("id", { name: "id", type: "id", notNull: true, primaryKey: true, default: undefined });
        continue;
      }
      const cm = /^([^:]+):([ItLvibrBe])(\d+)?(!)?(\*)?(?:=(.*))?$/.exec(tok);
      if (!cm) {
        errors.push(`[schema-dsl] server/dbSchema.ts invalid column token "${tok}" in table "${tName}"`);
        continue;
      }
      let defVal;
      if (cm[6] !== undefined) {
        const v = cm[6];
        defVal = v === "@" ? "now" : v === "T" ? true : v === "F" ? false : v.startsWith("\"") ? JSON.parse(v) : Number(v);
      }
      cols.set(cm[1], { name: cm[1], type: TYPE_MAP[cm[2]], notNull: Boolean(cm[4]), primaryKey: Boolean(cm[5]), default: defVal });
    }
    dslTables.set(tName, cols);
  }

  assert.ok(drizzleTables.size >= 30, `Expected >= 30 drizzle tables, introspected ${drizzleTables.size}`);
  for (const [tName, dCols] of drizzleTables) {
    const sCols = dslTables.get(tName);
    if (!sCols) {
      errors.push(`[schema-drift] Table "${tName}" exists in drizzle/schema.ts but missing from server/dbSchema.ts`);
      continue;
    }
    for (const [colName, dc] of Object.entries(dCols)) {
      const sc = sCols.get(colName);
      if (!sc) {
        errors.push(`[schema-drift] Column "${tName}.${colName}" exists in drizzle/schema.ts but missing from server/dbSchema.ts`);
        continue;
      }
      const expectedColType = sc.type === "id" || sc.type === "int" || sc.type === "bigint" ? "SQLiteInteger"
        : sc.type === "bool" ? "SQLiteBoolean"
        : sc.type === "epoch" ? "SQLiteTimestamp"
        : sc.type === "real" ? "SQLiteReal"
        : "SQLiteText";
      if (dc.columnType !== expectedColType) {
        errors.push(`[schema-drift] Column type mismatch "${tName}.${colName}": drizzle=${dc.columnType} vs dbSchema=${sc.type}`);
      }
      const dNotNull = Boolean(dc.notNull);
      const sNotNull = Boolean(sc.notNull || sc.type === "id");
      if (dNotNull !== sNotNull) {
        errors.push(`[schema-drift] Nullability mismatch "${tName}.${colName}": drizzle=${dNotNull} vs dbSchema=${sNotNull}`);
      }
      if (sc.type !== "id") {
        const dHasDef = Boolean(dc.hasDefault);
        const sHasDef = sc.default !== undefined;
        if (dHasDef !== sHasDef) {
          errors.push(`[schema-drift] Default presence mismatch "${tName}.${colName}": drizzle=${dHasDef} vs dbSchema=${sHasDef}`);
        } else if (sc.default !== undefined && sc.default !== "now" && dc.default !== sc.default) {
          errors.push(`[schema-drift] Default value mismatch "${tName}.${colName}": drizzle=${JSON.stringify(dc.default)} vs dbSchema=${JSON.stringify(sc.default)}`);
        }
      }
      if (colName === "proxyProtocolVersion" && (dc.default !== 1 || sc.default !== 1)) {
        errors.push(`[wire-contract] "${tName}.proxyProtocolVersion" must default to 1 (got drizzle=${dc.default}, dbSchema=${sc.default})`);
      }
    }
    for (const colName of sCols.keys()) {
      if (!(colName in dCols)) {
        errors.push(`[schema-drift] Column "${tName}.${colName}" exists in server/dbSchema.ts but missing from drizzle/schema.ts`);
      }
    }
  }
  for (const tName of dslTables.keys()) {
    if (!drizzleTables.has(tName)) {
      errors.push(`[schema-drift] Table "${tName}" exists in server/dbSchema.ts but missing from drizzle/schema.ts`);
    }
  }

  // MIGRATION_TABLES (server/dbSchema.ts) === IMPORT_ORDER (server/migration.ts) parity
  const parseStrArray = (src, name) => {
    const match = src.match(new RegExp(`const\\s+${name}\\s*=\\s*\\[([\\s\\S]*?)\\]\\s*as\\s+const`));
    return match ? [...match[1].matchAll(/"([^"]+)"/g)].map((x) => x[1]) : [];
  };
  const migTables = parseStrArray(dbSchemaSrc, "MIGRATION_TABLES");
  const impOrder = parseStrArray(migrationSrc, "IMPORT_ORDER");
  const migSet = new Set(migTables), impSet = new Set(impOrder);
  if (migTables.length === 0 || impOrder.length === 0) {
    errors.push(`[migration-parity] failed to parse MIGRATION_TABLES (${migTables.length}) or IMPORT_ORDER (${impOrder.length})`);
  } else {
    if (migSet.size !== migTables.length) errors.push(`[migration-parity] duplicate entries in MIGRATION_TABLES`);
    if (impSet.size !== impOrder.length) errors.push(`[migration-parity] duplicate entries in IMPORT_ORDER`);
    for (const t of migSet) if (!impSet.has(t)) errors.push(`[migration-parity] "${t}" in MIGRATION_TABLES but missing from IMPORT_ORDER`);
    for (const t of impSet) if (!migSet.has(t)) errors.push(`[migration-parity] "${t}" in IMPORT_ORDER but missing from MIGRATION_TABLES`);
  }
}

// 8. formal/inv_*.smt2 and formal/tla/*.tla cited source files must exist directly (no formal/INVARIANTS.md needed)
{
  const formalDir = path.join(rootDir, "formal");
  const tlaDir = path.join(formalDir, "tla");
  const formalFiles = [
    ...(fs.existsSync(formalDir) ? fs.readdirSync(formalDir).filter((f) => f.endsWith(".smt2")).sort().map((f) => path.join(formalDir, f)) : []),
    ...(fs.existsSync(tlaDir) ? fs.readdirSync(tlaDir).filter((f) => f.endsWith(".tla")).sort().map((f) => path.join(tlaDir, f)) : []),
  ];
  assert.ok(formalFiles.length >= 24, `Expected >= 24 formal specs (20 .smt2 + 4 .tla), found ${formalFiles.length}`);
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

// 9. Rust dataplane/src/ safety invariants & Cargo.toml zero-dep / panic="abort" checks
{
  const cargoPath = path.join(rootDir, "dataplane", "Cargo.toml");
  if (fs.existsSync(cargoPath)) {
    const cargoSrc = fs.readFileSync(cargoPath, "utf8");
    if (!/panic\s*=\s*"abort"/.test(cargoSrc)) {
      errors.push(`[rust-safety] dataplane/Cargo.toml must set panic = "abort"`);
    }
    const depsMatch = cargoSrc.match(/\[dependencies\]([\s\S]*?)(?:\n\[|$)/);
    if (depsMatch) {
      const depLines = depsMatch[1].split("\n").map((l) => l.replace(/#.*$/, "").trim()).filter(Boolean);
      if (depLines.length > 0) {
        errors.push(`[rust-deps] dataplane/Cargo.toml must have zero external dependencies (found: ${depLines.join(", ")})`);
      }
    }
  }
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

// 10. Kernel opt-in safety defaults (kTLS=false, MPTCP=false, XDP=false)
{
  const ktlsPatchPath = path.join(rootDir, "scripts", "realm-patches", "patches", "kaminari.patch");
  if (!fs.existsSync(ktlsPatchPath)) {
    errors.push(`[kernel-defaults] missing scripts/realm-patches/patches/kaminari.patch (kTLS opt-in patch)`);
  } else {
    const src = fs.readFileSync(ktlsPatchPath, "utf8");
    if (!/\+fn\s+parse_ktls_flag[\s\S]*?\+\s*it\.any\(\|kv\|\s*kv\.eq_ignore_ascii_case\("ktls"\)\)/.test(src)) {
      errors.push(`[kernel-defaults] scripts/realm-patches/patches/kaminari.patch kTLS must remain opt-in (default false)`);
    }
  }
  const mptcpPath = path.join(rootDir, "scripts", "runtime-patches", "overlay", "internal", "ctx", "mptcp.go");
  if (fs.existsSync(mptcpPath)) {
    const src = fs.readFileSync(mptcpPath, "utf8");
    if (!/func\s+MPTCPFromContext[\s\S]*?return\s+false/.test(src)) {
      errors.push(`[kernel-defaults] scripts/runtime-patches/overlay/internal/ctx/mptcp.go MPTCP must default to false`);
    }
  }
  const ebpfCommonPath = path.join(rootDir, "agent", "ebpf_common.go");
  if (fs.existsSync(ebpfCommonPath)) {
    const src = fs.readFileSync(ebpfCommonPath, "utf8");
    if (!src.includes("JUSTFORWARD_ENABLE_XDP")) {
      errors.push(`[kernel-defaults] agent/ebpf_common.go must gate XDP behind JUSTFORWARD_ENABLE_XDP`);
    }
  }
}

// 11. eBPF assets SHA256SUMS verification & zero host path (/Users/) leaks in .o binaries
{
  const ebpfDir = path.join(rootDir, "agent", "ebpf_assets");
  if (fs.existsSync(ebpfDir)) {
    const sumsPath = path.join(ebpfDir, "SHA256SUMS");
    const objs = fs.readdirSync(ebpfDir).filter((f) => f.endsWith(".o")).sort();
    if (objs.length > 0 && !fs.existsSync(sumsPath)) {
      errors.push(`[ebpf-repro] missing agent/ebpf_assets/SHA256SUMS for eBPF objects`);
    } else if (fs.existsSync(sumsPath)) {
      const sums = new Map();
      for (const line of fs.readFileSync(sumsPath, "utf8").split("\n")) {
        const lm = line.trim().match(/^([0-9a-f]{64})\s+\*?(.+)$/i);
        if (lm) sums.set(lm[2].trim(), lm[1].toLowerCase());
      }
      for (const obj of objs) {
        const buf = fs.readFileSync(path.join(ebpfDir, obj));
        const actual = crypto.createHash("sha256").update(buf).digest("hex");
        if (sums.get(obj) !== actual) {
          errors.push(`[ebpf-repro] agent/ebpf_assets/${obj} SHA-256 mismatch against SHA256SUMS`);
        }
        if (buf.includes(Buffer.from("/Users/"))) {
          errors.push(`[ebpf-repro] agent/ebpf_assets/${obj} leaks host path "/Users/"`);
        }
      }
    }
  }
}

// 12. Sanitizer-gating of 100x timing ratio assertions
{
  const goBench = path.join(rootDir, "agent", "bench_100x_test.go");
  if (fs.existsSync(goBench)) {
    const src = fs.readFileSync(goBench, "utf8");
    if (!src.includes("goRaceEnabled")) {
      errors.push(`[bench-sanitizer] agent/bench_100x_test.go must gate timing ratio assertions off under goRaceEnabled`);
    }
  }
  const rsTests = path.join(rootDir, "dataplane", "src", "tests.rs");
  if (fs.existsSync(rsTests)) {
    const src = fs.readFileSync(rsTests, "utf8");
    if (src.includes("bench_100x") && !src.includes("#[cfg(not(debug_assertions))]")) {
      errors.push(`[bench-sanitizer] dataplane/src/tests.rs must gate 100x assertions with #[cfg(not(debug_assertions))]`);
    }
  }
}

// 13. Dead shared/ file check & zero `: any` / `as any` in non-test shared/*.ts
{
  const importedShared = new Set();
  const scanRoots = [
    [path.join(rootDir, "client", "src"), [".ts", ".tsx"]],
    [path.join(rootDir, "server"), [".ts"]],
    [path.join(rootDir, "shared"), [".ts"]],
    [path.join(rootDir, "scripts"), [".ts", ".mjs"]],
  ];
  for (const [dir, exts] of scanRoots) {
    for (const file of walkFiles(dir, exts)) {
      const rel = path.relative(rootDir, file).replace(/\\/g, "/");
      const src = fs.readFileSync(file, "utf8");
      for (const imp of extractImports(src)) {
        let resolved = null;
        if (imp.spec.startsWith("@shared/")) {
          resolved = path.join(rootDir, "shared", imp.spec.slice("@shared/".length));
        } else if (imp.spec.startsWith(".")) {
          resolved = path.resolve(path.dirname(file), imp.spec);
        }
        if (!resolved) continue;
        if (!path.extname(resolved)) resolved += ".ts";
        const targetRel = path.relative(rootDir, resolved).replace(/\\/g, "/");
        if (targetRel.startsWith("shared/") && targetRel.endsWith(".ts") && targetRel !== rel) {
          importedShared.add(targetRel);
        }
      }
    }
  }
  for (const file of walkFiles(path.join(rootDir, "shared"), [".ts"])) {
    const rel = path.relative(rootDir, file).replace(/\\/g, "/");
    if (rel.endsWith(".test.ts")) continue;
    if (rel !== "shared/runtimeBuild.ts" && !importedShared.has(rel)) {
      errors.push(`[dead-shared] ${rel}: unused shared module (no imports in client/src, server, shared, or scripts)`);
    }
    const clean = stripCommentsForScan(fs.readFileSync(file, "utf8"));
    if (/:\s*any\b|\bas\s+any\b|[,<]\s*any\b/.test(clean)) {
      errors.push(`[shared-types] ${rel}: non-test shared code must not use "any"`);
    }
  }
  // 13b. Zero dead exported functions in shared/ and server/routers/ (from Phase 3.2 ablation audit)
  const corpus = [];
  for (const [dir, exts] of scanRoots) {
    for (const file of walkFiles(dir, exts)) {
      corpus.push({ rel: path.relative(rootDir, file).replace(/\\/g, "/"), src: fs.readFileSync(file, "utf8") });
    }
  }
  for (const file of [...walkFiles(path.join(rootDir, "shared"), [".ts"]), ...walkFiles(path.join(rootDir, "server", "routers"), [".ts"])]) {
    const rel = path.relative(rootDir, file).replace(/\\/g, "/");
    if (rel.endsWith(".test.ts") || rel === "shared/runtimeBuild.ts") continue;
    const clean = stripCommentsForScan(fs.readFileSync(file, "utf8"));
    for (const m of clean.matchAll(/^export\s+(?:async\s+)?function\s+([A-Za-z0-9_]+)/gm)) {
      const symRe = new RegExp(`\\b${m[1]}\\b`);
      if (!corpus.some((c) => c.rel !== rel && symRe.test(c.src))) {
        errors.push(`[dead-export] ${rel}: exported function "${m[1]}" has no external callers`);
      }
    }
  }
}

if (errors.length > 0) {
  console.error(`Repo hygiene check FAILED (${errors.length} issue${errors.length === 1 ? "" : "s"}):`);
  for (const err of errors) console.error(`  - ${err}`);
  process.exit(1);
}

console.log("repo hygiene ok: import boundaries, runtime schema parity, migration parity, version pins, formal refs, Rust/eBPF safety, kernel defaults, sanitizer gates, and shared hygiene verified.");
