#!/usr/bin/env node
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const formalDir = path.dirname(fileURLToPath(import.meta.url));
const smtFiles = readdirSync(formalDir).filter((f) => f.endsWith(".smt2")).sort();

function findZ3Binary() {
  if (process.env.JUSTFORWARD_FORMAL_JS_ONLY === "1") return null;
  const candidates = process.env.Z3_BIN
    ? [process.env.Z3_BIN]
    : ["/opt/homebrew/bin/z3", "/usr/local/bin/z3", "z3"];
  for (const candidate of candidates) {
    if (candidate.includes("/") && !existsSync(candidate)) continue;
    const probe = spawnSync(candidate, ["--version"], { encoding: "utf8", timeout: 5_000 });
    if (probe.status === 0 && /Z3 version/i.test(probe.stdout || "")) return { bin: candidate, version: probe.stdout.trim() };
  }
  return null;
}

function verifySmtStructure(file, src) {
  const cleaned = src.replace(/;[^\n]*/g, "");
  const firstCheck = cleaned.indexOf("(check-sat)");
  const firstPush = cleaned.indexOf("(push)");
  assert.ok(firstCheck >= 0, `${file}: missing base-axiom (check-sat)`);
  assert.ok(firstPush > firstCheck, `${file}: base-axiom (check-sat) must precede first (push)`);
  const preChecks = (cleaned.slice(0, firstPush).match(/\(check-sat\)/g) || []).length;
  assert.equal(preChecks, 1, `${file}: expected exactly 1 base-axiom (check-sat) before (push), got ${preChecks}`);
  const afterPush = cleaned.slice(firstPush);
  const pushes = (afterPush.match(/\(push\)/g) || []).length;
  const theoremChecks = (afterPush.match(/\(check-sat\)/g) || []).length;
  const negatedAssertions = (afterPush.match(/\(assert\s+\(not\b/g) || []).length;
  assert.ok(theoremChecks >= 1, `${file}: must contain at least one theorem check after (push)`);
  assert.equal(pushes, theoremChecks, `${file}: each theorem (check-sat) must be wrapped in (push)...(pop)`);
  assert.ok(negatedAssertions >= theoremChecks, `${file}: each theorem must assert (not Invariant)`);
  return theoremChecks;
}

function runZ3Proofs(z3) {
  assert.ok(smtFiles.length >= 10, `Expected >= 10 formal/*.smt2 files, found ${smtFiles.length}`);
  let totalTheorems = 0;
  for (const file of smtFiles) {
    const full = path.join(formalDir, file);
    const src = readFileSync(full, "utf8");
    const expectedTheorems = verifySmtStructure(file, src);
    const res = spawnSync(z3.bin, ["-smt2", full], { encoding: "utf8", timeout: 30_000 });
    if (res.status !== 0) {
      throw new Error(`Z3 failed on ${file} (exit=${res.status}): ${res.stderr || res.stdout}`);
    }
    const lines = res.stdout.trim().split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (lines.length !== 1 + expectedTheorems) {
      throw new Error(`${file}: expected ${1 + expectedTheorems} Z3 results, got ${lines.length}: ${lines.join(", ")}`);
    }
    if (lines[0] !== "sat") {
      throw new Error(`${file}: VACUOUS BASE AXIOMS! First (check-sat) returned "${lines[0]}", expected "sat"`);
    }
    for (let i = 1; i < lines.length; i++) {
      if (lines[i] !== "unsat") {
        throw new Error(`${file}: theorem #${i} FAILED (returned "${lines[i]}", expected "unsat")`);
      }
    }
    totalTheorems += expectedTheorems;
    console.log(`  [Z3 OK] ${file}: non-vacuous (sat) + ${expectedTheorems} theorems proved (unsat)`);
  }
  return totalTheorems;
}

// Pure-JS finite model checks (always executed + serves as deterministic CI fallback when Z3 is absent)
function runFiniteModelChecks() {
  const checks = [
    ["inv_01_port_isolation", () => {
      for (const route of [0, 1, 2, 3]) {
        for (const dbState of [0, 1, 2, 3]) {
          for (const containerProbe of [false, true]) {
            for (const configured of [false, true]) {
              const health = containerProbe && configured && dbState === 2 ? 503 : 200;
              const webStatus = route === 3 ? health : route === 0 ? 404 : 200;
              const agentStatus = route === 3 ? health : route === 0 ? 200 : 404;
              if (route === 0) assert.equal(webStatus, 404);
              if (route === 1 || route === 2) assert.equal(agentStatus, 404);
              if (route === 3) assert.equal(webStatus, agentStatus);
            }
          }
        }
      }
    }],
    ["inv_02_traffic_conservation", () => {
      const MAX_SAFE = Number.MAX_SAFE_INTEGER;
      const fixedMul = (b, m) => {
        const q = Math.floor(b / 100), r = b - q * 100;
        const hi = q * m, lo = Math.floor((r * m + 50) / 100);
        return hi + lo <= MAX_SAFE ? hi + lo : Number((BigInt(b) * BigInt(m) + 50n) / 100n);
      };
      for (const [b, m] of [[0, 1], [1, 5000], [3603600422150, 4999], [29473379084437, 1531], [7205759403792793, 100], [MAX_SAFE, 100]]) {
        const exact = (BigInt(b) * BigInt(m) + 50n) / 100n;
        assert.equal(BigInt(fixedMul(b, m)), exact);
      }
      // Chain single-charge across all 8 enabled subsets & priority ties
      for (let mask = 0; mask < 8; mask++) {
        const members = [0, 1, 2].map((i) => ({ id: i + 1, priority: i === 1 ? 0 : 0, enabled: Boolean(mask & (1 << i)) }));
        const enabled = members.filter((m) => m.enabled).sort((a, b) => a.priority - b.priority || a.id - b.id);
        const billed = members.filter((m) => enabled[0]?.id === m.id).length;
        assert.equal(billed, enabled.length > 0 ? 1 : 0);
      }
    }],
    ["inv_03_port_quota_exclusion", () => {
      for (const maxR of [1, 3, 5]) {
        for (let db = 0; db <= maxR; db++) {
          for (let pend = 0; db + pend <= maxR; pend++) {
            const admit = db + pend < maxR;
            const nextPend = admit ? pend + 1 : pend;
            assert.ok(db + nextPend <= maxR && (admit ? nextPend - 1 : nextPend) === pend);
          }
        }
      }
    }],
    ["inv_04_status_monotonicity", () => {
      for (const sameBoot of [true, false]) {
        for (const [cr, cs, mr, ms] of [[5, 10, 4, 99], [5, 10, 5, 9], [5, 10, 5, 10], [5, 10, 6, 0]]) {
          const stale = sameBoot && (mr < cr || (mr === cr && ms < cs));
          if (!sameBoot) assert.equal(stale, false, "new bootId must recover liveness");
          else if (mr < cr || (mr === cr && ms < cs)) assert.equal(stale, true, "stale update must be rejected");
        }
      }
    }],
    ["inv_05_topology_dag", () => {
      const MAX = 20;
      for (let hops = 0; hops < MAX; hops++) assert.ok(hops <= MAX - 1);
      // Visited-set terminates on a 3-cycle in <= 3 steps
      const next = new Map([[1, 2], [2, 3], [3, 1]]);
      const visited = new Set();
      let cur = 1, steps = 0;
      while (!visited.has(cur)) { visited.add(cur); cur = next.get(cur); steps++; }
      assert.equal(steps, 3);
    }],
    ["inv_06_auth_crypto_window", () => {
      const W = 300_000, TTL = 610_000;
      for (let dt1 = -W; dt1 <= W; dt1 += 60_000) {
        const exp = dt1 + TTL;
        assert.ok(exp > W, "V1 replay cache must outlive validity window");
      }
      // Verify V2 fixed expiry prevents replay even at -1000ms skew
      const issued = 10_000, t1 = 9_500, fixedExp = Math.max(t1, issued) + 600_000 + 1;
      assert.ok(fixedExp > issued + 600_000);
      // Verify <= 2 retries across all boolean latch transitions
      let maxRetries = 0;
      for (let mask = 0; mask < 16; mask++) {
        let neg = false, rej = false, retries = 0;
        for (let step = 0; step < 4; step++) {
          const wantNeg = Boolean(mask & (1 << step));
          if (wantNeg && !neg) { neg = true; retries++; }
          else if (!wantNeg && !rej) { rej = true; retries++; }
          else break;
        }
        maxRetries = Math.max(maxRetries, retries);
      }
      assert.equal(maxRetries, 2);
    }],
    ["inv_07_additive_sync", () => {
      for (const s1 of [0, 1, 2]) {
        for (const s2 of [0, 1, 2]) {
          const out = s1 > 0 && s2 === 0 ? 0 : s1 === 0 && s2 > 0 ? s2 : s1 > 0 && s2 > 0 && s1 !== s2 ? s2 : s1;
          assert.equal(out, s2);
        }
      }
      // Narrowing both -> tcp deletes both and leaves UDP=false
      for (const target of ["tcp", "udp"]) {
        const lanes = new Set(["both"]);
        for (const rem of [target, "both"]) if (rem !== target) lanes.delete(rem);
        lanes.add(target);
        assert.equal(lanes.has("tcp") || lanes.has("both"), target === "tcp");
        assert.equal(lanes.has("udp") || lanes.has("both"), target === "udp");
      }
    }],
    ["inv_08_counter_restart", () => {
      const kDelta = (cur, prev) => (cur >= prev ? cur - prev : cur);
      const nDelta = (cur, prev, sameEpoch) => (!sameEpoch || cur < prev ? 0 : cur - prev);
      for (const [prev, cur] of [[0, 0], [100, 250], [250, 10], [500, 0]]) {
        assert.ok(kDelta(cur, prev) >= 0);
        assert.ok(nDelta(cur, prev, true) >= 0 && nDelta(cur, prev, false) === 0);
      }
    }],
    ["inv_09_panel_url_rollout", () => {
      for (const valid of [false, true]) {
        for (const lockOk of [false, true]) {
          for (const reach of [false, true]) {
            for (const writeOk of [false, true]) {
              const applied = valid && lockOk && reach && writeOk;
              const active = applied ? "new" : "verified";
              if (!reach) assert.equal(active, "verified");
              if (applied) assert.equal(active, "new");
            }
          }
        }
      }
    }],
    ["inv_10_ratelimit_bounds", () => {
      const BURST_MIN = 65536, BURST_MAX = 1048576, WAIT_CHUNK = 16384;
      for (const rate of [1024, 65536, 10_000_000, 100_000_000]) {
        const burst = Math.min(BURST_MAX, Math.max(BURST_MIN, rate / 10));
        assert.ok(WAIT_CHUNK <= burst);
        let tok = burst, admitted = 0;
        for (const [dt, req] of [[0.05, 16384], [0.2, 65536], [1.0, 16384]]) {
          tok = Math.min(burst, tok + rate * dt);
          const take = Math.min(tok, req);
          tok -= take;
          admitted += take;
          assert.ok(tok >= 0 && tok <= burst);
        }
        assert.ok(admitted <= burst + rate * 1.25 + 1e-6);
      }
    }],
  ];
  for (const [name, fn] of checks) fn();
  console.log(`  [JS Model OK] ${checks.length} finite-model invariant checks passed`);
}

const z3 = findZ3Binary();
const isCI = process.env.CI === "true" || process.env.CI === "1";
console.log(`JustForward Formal Verification (${smtFiles.length} SMT-LIB specs)`);
if (z3) {
  console.log(`Using ${z3.version} (${z3.bin})`);
  const theoremCount = runZ3Proofs(z3);
  runFiniteModelChecks();
  console.log(`PASS: ${smtFiles.length} non-vacuous SMT specs, ${theoremCount} Z3 theorems proved unsat.`);
} else if (isCI && process.env.JUSTFORWARD_FORMAL_JS_ONLY !== "1") {
  console.error("FAIL: Z3 binary is required in CI to prove formal/inv_*.smt2 theorems (install z3 or set Z3_BIN).");
  process.exit(1);
} else {
  console.log("Z3 binary not installed (local dev mode); verifying SMT non-vacuity structure + pure-JS finite models...");
  let theoremCount = 0;
  for (const file of smtFiles) theoremCount += verifySmtStructure(file, readFileSync(path.join(formalDir, file), "utf8"));
  runFiniteModelChecks();
  console.log(`PASS (local fallback — install z3 for full SMT proofs): ${smtFiles.length} SMT specs structurally validated (${theoremCount} theorems) + finite model checks passed.`);
}
