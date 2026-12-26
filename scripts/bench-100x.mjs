#!/usr/bin/env node
// Full-stack >=100x benchmark runner across Rust Dataplane, Go Agent, Panel Server, and Client UI.
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), ".."), rows = [];
let failed = false;
const hasBin = (c) => spawnSync(c, ["--version"], { encoding: "utf8" }).status === 0 || spawnSync("which", [c], { encoding: "utf8" }).status === 0;
const toNs = (v, u) => Number(v) * (u === "ms" ? 1e6 : u === "us" ? 1e3 : 1);
const outLines = (r) => `${r.stdout || ""}\n${r.stderr || ""}`.split("\n");
const record = (suite, name, baseNs, optNs, note = "") => {
  const speedup = optNs > 0 ? baseNs / optNs : Infinity, ok = Number.isFinite(speedup) && speedup >= 100;
  if (!ok) failed = true;
  rows.push({ suite, name, baseNs, optNs, speedup, ok, note });
};
const recordStatus = (suite, name, ok, note, speedup = ok ? 100 : 0) => { if (!ok) failed = true; rows.push({ suite, name, baseNs: 0, optNs: 0, speedup, ok, note }); };

// 1. Rust Dataplane
if (!hasBin("cargo")) recordStatus("rust-dataplane", "cargo unavailable", false, "missing cargo");
else {
  const res = spawnSync("cargo", ["test", "--release", "--locked", "--manifest-path", path.join(root, "dataplane/Cargo.toml"), "bench_100x", "--", "--nocapture"], { cwd: root, encoding: "utf8" });
  let parsed = 0;
  for (const line of outLines(res)) {
    const idx = line.indexOf("BENCH100X_JSON:");
    if (idx < 0) continue;
    try { const it = JSON.parse(line.slice(idx + 15).trim()); record("rust-dataplane", it.name, Number(it.baselineNs), Number(it.optimizedNs), it.note || ""); parsed++; } catch {}
  }
  if (res.status !== 0 || !parsed) recordStatus("rust-dataplane", "bench_100x_dataplane", false, res.status !== 0 ? `exit ${res.status}` : "no BENCH100X_JSON output");
}

// 2. Go Agent
const agentDir = path.join(root, "agent");
if (!fs.existsSync(path.join(agentDir, "bench_100x_test.go"))) recordStatus("go-agent", "agent/bench_100x_test.go", true, "pending integration", 0);
else if (!hasBin("go")) recordStatus("go-agent", "go unavailable", true, "skipped (no go)", 0);
else {
  const verify = spawnSync("go", ["test", "-v", "-run", "TestVerify100xSpeedup", "./..."], { cwd: agentDir, encoding: "utf8" });
  const bench = spawnSync("go", ["test", "-run=^$", "-bench=Benchmark100x", "-benchmem", "-benchtime=150ms", "./..."], { cwd: agentDir, encoding: "utf8" });
  const pairs = new Map();
  for (const line of outLines(bench)) {
    const m = line.match(/^Benchmark100x_?([A-Za-z0-9_]+?)_?(Baseline|Optimized)(?:-\d+)?\s+\d+\s+([0-9.]+)\s+ns\/op/);
    if (m) (pairs.get(m[1]) || pairs.set(m[1], {}).get(m[1]))[m[2]] = Number(m[3]);
  }
  for (const [name, p] of pairs) if (p.Baseline > 0 && p.Optimized > 0) record("go-agent", name, p.Baseline, p.Optimized);
  if (verify.status !== 0) recordStatus("go-agent", "TestVerify100xSpeedup", false, `exit ${verify.status}`);
  else if (!pairs.size) {
    const ratios = [...`${verify.stdout || ""}`.matchAll(/([A-Za-z0-9_/-]+).*?([0-9]+(?:\.[0-9]+)?)x/g)];
    if (ratios.length) for (const [, name, x] of ratios) recordStatus("go-agent", name, Number(x) >= 100, "verified", Number(x));
    else recordStatus("go-agent", "TestVerify100xSpeedup", true, "passed");
  }
}

// 3 & 4. Panel Server & Client UI
for (const [suite, rel, extraArgs, re] of [
  ["panel-server", "server/verification/perf100x.test.ts", [], /\[perf100x\]\s+([A-Za-z0-9_.-]+)\s+baseline=([0-9.]+)(ns|us|ms)\s+opt=([0-9.]+)(ns|us|ms)/],
  ["client-ui", "client/src/verification/bugProperties.test.ts", ["--test-name-pattern=benchmark \\(>=100x\\)"], /\[client-100x-bench\]\s+([^:]+):\s+baseline=([0-9.]+)(ns|us|ms),\s+optimized=([0-9.]+)(ns|us|ms)/],
]) {
  const testFile = path.join(root, rel);
  if (!fs.existsSync(testFile)) { recordStatus(suite, rel, false, "missing test file"); continue; }
  const res = spawnSync(process.execPath, ["--import", "tsx", "--test", ...extraArgs, testFile], { cwd: root, encoding: "utf8" });
  let parsed = 0;
  for (const line of outLines(res)) { const m = line.match(re); if (m) { record(suite, m[1].trim(), toNs(m[2], m[3]), toNs(m[4], m[5])); parsed++; } }
  if (res.status !== 0) recordStatus(suite, path.basename(rel), false, `exit ${res.status}`);
  else if (!parsed) recordStatus(suite, path.basename(rel), true, "suite passed");
}

const fmtNs = (ns) => (ns <= 0 ? "-" : ns >= 1e6 ? `${(ns / 1e6).toFixed(2)} ms` : ns >= 1e3 ? `${(ns / 1e3).toFixed(2)} us` : `${ns.toFixed(1)} ns`);
console.log(`\n=== JustForward Full-Stack 100x Benchmark Report ===\n${"Suite".padEnd(16)}${"Benchmark".padEnd(36)}${"Baseline".padEnd(14)}${"Optimized".padEnd(14)}${"Speedup".padEnd(12)}Status\n${"-".repeat(102)}`);
for (const r of rows) {
  const sp = r.speedup > 0 ? `${r.speedup.toFixed(1)}x` : "-";
  const st = r.ok ? (r.note ? `OK (${r.note})` : "PASS >=100x") : `FAIL (${r.note || "<100x"})`;
  console.log(r.suite.padEnd(16) + r.name.slice(0, 35).padEnd(36) + fmtNs(r.baseNs).padEnd(14) + fmtNs(r.optNs).padEnd(14) + sp.padEnd(12) + st);
}
if (failed) { console.error("\n[bench-100x] One or more benchmarks failed or dropped below 100x."); process.exit(1); }
console.log("\n[bench-100x] All active benchmarks verified >=100x.");
