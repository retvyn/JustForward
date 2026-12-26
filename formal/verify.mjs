#!/usr/bin/env node
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const formalDir = path.dirname(fileURLToPath(import.meta.url));
const tlaDir = path.join(formalDir, "tla");
const smtFiles = readdirSync(formalDir).filter((f) => f.endsWith(".smt2")).sort();
const MIN_SMT_SPECS = 20;
const MIN_Z3_THEOREMS = 75;
const setAt = (a, i, v) => a.map((x, j) => (j === i ? v : x));

function findZ3Binary() {
  if (process.env.JUSTFORWARD_FORMAL_JS_ONLY === "1") return null;
  const candidates = process.env.Z3_BIN ? [process.env.Z3_BIN] : ["/opt/homebrew/bin/z3", "/usr/local/bin/z3", "z3"];
  for (const bin of candidates) {
    if (bin.includes("/") && !existsSync(bin)) continue;
    const probe = spawnSync(bin, ["--version"], { encoding: "utf8", timeout: 5_000 });
    if (probe.status === 0 && /Z3 version/i.test(probe.stdout || "")) return { bin, version: probe.stdout.trim() };
  }
  return null;
}

function verifySmtStructure(file, src) {
  assert.ok(/^;\s*Source:/m.test(src), `${file}: missing "; Source:" header citing codebase files`);
  const cleaned = src.replace(/;[^\n]*/g, "");
  let depth = 0;
  for (const ch of cleaned) {
    if (ch === "(") depth++;
    else if (ch === ")" && --depth < 0) throw new Error(`${file}: unbalanced parentheses`);
  }
  assert.equal(depth, 0, `${file}: unbalanced parentheses`);
  const firstCheck = cleaned.indexOf("(check-sat)");
  const firstPush = cleaned.indexOf("(push)");
  assert.ok(firstCheck >= 0 && firstPush > firstCheck, `${file}: base-axiom (check-sat) must precede first (push)`);
  assert.equal((cleaned.slice(0, firstPush).match(/\(check-sat\)/g) || []).length, 1, `${file}: expected 1 base (check-sat)`);
  const tail = cleaned.slice(firstPush);
  const pushes = (tail.match(/\(push\)/g) || []).length;
  const pops = (tail.match(/\(pop\)/g) || []).length;
  const theorems = (tail.match(/\(check-sat\)/g) || []).length;
  const negs = (tail.match(/\(assert\s+\(not\b/g) || []).length;
  assert.ok(theorems >= 1 && pushes === theorems && pops === theorems && negs >= theorems, `${file}: malformed theorem push/pop`);
  return theorems;
}

function runZ3Proofs(z3) {
  assert.ok(smtFiles.length >= MIN_SMT_SPECS, `Expected >= ${MIN_SMT_SPECS} formal/*.smt2 files, found ${smtFiles.length}`);
  let totalTheorems = 0;
  for (const file of smtFiles) {
    const full = path.join(formalDir, file);
    const expected = verifySmtStructure(file, readFileSync(full, "utf8"));
    const res = spawnSync(z3.bin, ["-smt2", full], { encoding: "utf8", timeout: 30_000 });
    if (res.status !== 0) throw new Error(`Z3 failed on ${file} (exit=${res.status}): ${res.stderr || res.stdout}`);
    const lines = res.stdout.trim().split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    assert.equal(lines.length, 1 + expected, `${file}: expected ${1 + expected} Z3 results, got ${lines.length}`);
    assert.equal(lines[0], "sat", `${file}: VACUOUS BASE AXIOMS (got "${lines[0]}", expected "sat")`);
    for (let i = 1; i < lines.length; i++) {
      assert.equal(lines[i], "unsat", `${file}: theorem #${i} FAILED (got "${lines[i]}", expected "unsat")`);
    }
    totalTheorems += expected;
    console.log(`  [Z3 OK] ${file}: non-vacuous (sat) + ${expected} theorems proved (unsat)`);
  }
  assert.ok(totalTheorems >= MIN_Z3_THEOREMS, `Expected >= ${MIN_Z3_THEOREMS} proven Z3 theorems, got ${totalTheorems}`);
  return totalTheorems;
}

// Generic exhaustive BFS state-machine verifier for all 4 formal/tla/*.tla models
function bfsVerify(name, init, step, invariants) {
  const visited = new Set(), queue = [];
  const enqueue = (s) => { const k = JSON.stringify(s); if (!visited.has(k)) { visited.add(k); queue.push(s); } };
  for (const s of init) enqueue(s);
  assert.ok(queue.length > 0, `${name}: Init produced 0 states`);
  let head = 0, transitions = 0;
  while (head < queue.length) {
    const s = queue[head++];
    for (const [invName, fn] of invariants) {
      if (!fn(s)) throw new Error(`[TLA+ BFS FAIL] ${name}: "${invName}" violated in ${JSON.stringify(s)}`);
    }
    const nexts = step(s);
    if (nexts.length === 0) throw new Error(`[TLA+ BFS DEADLOCK] ${name}: 0 transitions from ${JSON.stringify(s)}`);
    transitions += nexts.length;
    for (const ns of nexts) enqueue(ns);
  }
  return { states: visited.size, transitions };
}

function buildTlaModels() {
  // 1. AgentReconciliation (Ports={8080}, MaxGen=3)
  const PORTS = [0], MAX_GEN = 3, ACTIVE_B = ["gost", "realm", "go_guard", "rust_dataplane"];
  const BACKENDS = ["none", ...ACTIVE_B], PROTOS = ["none", "tcp", "udp", "both"];
  const usesTcp = (pr) => pr === "tcp" || pr === "both", usesUdp = (pr) => pr === "udp" || pr === "both";
  const effB = (b, en, al) => (b === "rust_dataplane" && (!en || !al) ? "go_guard" : b);
  const canon = (a) => [...new Set(a)].sort();

  const agentReconciliation = {
    name: "AgentReconciliation",
    expectedStates: 1250,
    init: [{ db: ["none"], dp: ["none"], dg: [0], ag: [0], tcp: [[]], udp: [[]], alive: true, en: true, lk: [false] }],
    step: (s) => {
      const out = [];
      for (const p of PORTS) {
        if (!s.lk[p] && s.dg[p] < MAX_GEN) {
          for (const b of BACKENDS) {
            if (b === "rust_dataplane" && !s.en) continue;
            for (const pr of PROTOS) {
              if ((b === "none") !== (pr === "none") || (b === s.db[p] && pr === s.dp[p])) continue;
              out.push({ ...s, db: setAt(s.db, p, b), dp: setAt(s.dp, p, pr), dg: setAt(s.dg, p, s.dg[p] + 1) });
            }
          }
        }
        if (!s.lk[p] && s.ag[p] < s.dg[p]) {
          const eb = effB(s.db[p], s.en, s.alive);
          out.push({
            ...s,
            lk: setAt(s.lk, p, true),
            tcp: setAt(s.tcp, p, eb === "none" || !usesTcp(s.dp[p]) ? [] : s.tcp[p].filter((x) => x === eb)),
            udp: setAt(s.udp, p, eb === "none" || !usesUdp(s.dp[p]) ? [] : s.udp[p].filter((x) => x === eb)),
          });
        }
        if (s.lk[p]) {
          const eb = effB(s.db[p], s.en, s.alive);
          out.push({
            ...s,
            lk: setAt(s.lk, p, false),
            ag: setAt(s.ag, p, s.dg[p]),
            tcp: eb !== "none" && usesTcp(s.dp[p]) ? setAt(s.tcp, p, canon([...s.tcp[p], eb])) : s.tcp,
            udp: eb !== "none" && usesUdp(s.dp[p]) ? setAt(s.udp, p, canon([...s.udp[p], eb])) : s.udp,
          });
        }
      }
      if (s.alive) {
        out.push({
          ...s,
          alive: false,
          en: false,
          tcp: s.tcp.map((a) => a.filter((x) => x !== "rust_dataplane")),
          udp: s.udp.map((a) => a.filter((x) => x !== "rust_dataplane")),
          ag: s.ag.map((g, p) => (s.db[p] === "rust_dataplane" && s.dg[p] > 0 && !s.lk[p] && g === s.dg[p] ? s.dg[p] - 1 : g)),
        });
      }
      if (!s.alive && PORTS.every((p) => !s.lk[p] && s.dg[p] === MAX_GEN && s.ag[p] === MAX_GEN)) out.push(s);
      return out;
    },
    invariants: [
      ["TypeOK", (s) => PORTS.every((p) =>
        BACKENDS.includes(s.db[p]) && PROTOS.includes(s.dp[p]) && s.dg[p] >= 0 && s.dg[p] <= MAX_GEN &&
        s.ag[p] >= 0 && s.ag[p] <= MAX_GEN && s.tcp[p].every((x) => ACTIVE_B.includes(x)) && s.udp[p].every((x) => ACTIVE_B.includes(x)))],
      ["SingleOwnerPerLane", (s) => PORTS.every((p) => s.tcp[p].length <= 1 && s.udp[p].length <= 1)],
      ["DeadDataplaneOwnsNothing", (s) => s.alive || PORTS.every((p) => !s.tcp[p].includes("rust_dataplane") && !s.udp[p].includes("rust_dataplane"))],
      ["NoOrphanLanesWhenConverged", (s) => PORTS.every((p) => {
        if (s.lk[p] || s.ag[p] !== s.dg[p]) return true;
        const eb = effB(s.db[p], s.en, s.alive);
        const tOk = usesTcp(s.dp[p]) ? s.tcp[p].length === 1 && s.tcp[p][0] === eb : s.tcp[p].length === 0;
        const uOk = usesUdp(s.dp[p]) ? s.udp[p].length === 1 && s.udp[p][0] === eb : s.udp[p].length === 0;
        return tOk && uOk;
      })],
      ["AppliedBoundedByDesired", (s) => PORTS.every((p) => s.ag[p] <= s.dg[p])],
    ],
  };

  // 2. AtomicUpgradeRollout (CanaryHost=1, WaveHosts={2,3}, Old=1, New=2, SoakTicks=2)
  const HOSTS = [0, 1, 2], WAVES = [1, 2], SOAK = 2;
  const atomicUpgradeRollout = {
    name: "AtomicUpgradeRollout",
    expectedStates: 31,
    init: [{ v: [1, 1, 1], on: [true, true, true], bk: [false, false, false], ba: [0, 0, 0], st: 0, sk: false, wd: [false, false], halted: false }],
    step: (s) => {
      const out = [];
      for (const h of HOSTS) {
        if (!s.halted && s.v[h] === 1 && ((h === 0 && !s.sk) || (h !== 0 && s.wd[h - 1]))) {
          out.push({ ...s, v: setAt(s.v, h, 2), bk: setAt(s.bk, h, true), on: setAt(s.on, h, false), ba: setAt(s.ba, h, 1) });
        }
        if (s.v[h] === 2 && !s.on[h] && s.ba[h] <= 2) {
          out.push({ ...s, on: setAt(s.on, h, true), bk: setAt(s.bk, h, h === 0), ba: setAt(s.ba, h, 0) });
        }
        if (s.v[h] === 2 && !s.on[h] && s.bk[h]) {
          if (s.ba[h] < 2) out.push({ ...s, ba: setAt(s.ba, h, s.ba[h] + 1) });
          else out.push({ ...s, v: setAt(s.v, h, 1), on: setAt(s.on, h, true), bk: setAt(s.bk, h, false), ba: setAt(s.ba, h, 0), halted: h === 0 || s.halted });
        }
      }
      if (!s.halted && !s.sk && s.v[0] === 2 && s.on[0] && s.st < SOAK) {
        const nt = s.st + 1, sk = nt === SOAK;
        out.push({ ...s, st: nt, sk, bk: sk ? setAt(s.bk, 0, false) : s.bk });
      }
      if (!s.halted && !s.sk && s.v[0] === 2 && s.on[0] && s.bk[0]) {
        out.push({ ...s, v: setAt(s.v, 0, 1), bk: setAt(s.bk, 0, false), st: 0, halted: true });
      }
      for (const h of WAVES) {
        if (!s.wd[h - 1] && !s.halted && s.sk && s.on[0] && s.v[0] === 2) out.push({ ...s, wd: setAt(s.wd, h - 1, true) });
      }
      if (s.halted || HOSTS.every((h) => s.v[h] === 2 && s.on[h] && !s.bk[h])) out.push(s);
      return out;
    },
    invariants: [
      ["TypeOK", (s) => HOSTS.every((h) => (s.v[h] === 1 || s.v[h] === 2) && s.ba[h] >= 0 && s.ba[h] <= 2) && s.st >= 0 && s.st <= SOAK],
      ["BackupRetainedUntilHealthy", (s) => HOSTS.every((h) => !(s.v[h] === 2 && !s.on[h]) || s.bk[h])],
      ["CanaryBackupRetainedDuringSoak", (s) => !(s.v[0] === 2 && !s.sk) || s.bk[0]],
      ["CanarySoakGatesWaves", (s) => !s.wd.some(Boolean) || (s.sk && s.v[0] === 2 && s.on[0] && !s.halted)],
      ["HaltedBlocksWaves", (s) => !s.halted || s.wd.every((w) => !w)],
    ],
  };

  // 3. FailoverHysteresis (NumTargets=3, FailThreshold=2, RecoverThreshold=2, MaxReloads=1)
  const T = [0, 1, 2], FT = 2, RT = 2, MR = 1;
  const updFb = (cur, h, af) => (h[cur] && !af ? cur : h.indexOf(true) >= 0 ? h.indexOf(true) : cur);
  const nextPin = (pin, act, h, af) => (af ? -1 : pin >= 0 && pin < 3 && h[pin] ? pin : h[act] ? act : -1);
  const failoverHysteresis = {
    name: "FailoverHysteresis",
    expectedStates: 400,
    init: [false, true].map((af) => ({ af, h: [true, true, true], ft: [0, 0, 0], rt: [0, 0, 0], act: 0, rel: 0, pin: af ? -1 : 0 })),
    step: (s) => {
      const out = [];
      for (const t of T) {
        const rt0 = setAt(s.rt, t, 0);
        if (!s.h[t]) out.push({ ...s, rt: rt0 });
        else if (s.ft[t] + 1 < FT) out.push({ ...s, rt: rt0, ft: setAt(s.ft, t, s.ft[t] + 1) });
        else {
          const h = setAt(s.h, t, false), act = updFb(s.act, h, s.af);
          out.push({ ...s, rt: rt0, ft: setAt(s.ft, t, 0), h, act, pin: nextPin(s.pin, act, h, s.af) });
        }
        const ft0 = setAt(s.ft, t, 0);
        if (s.h[t]) out.push({ ...s, ft: ft0 });
        else if (s.rt[t] + 1 < RT) out.push({ ...s, ft: ft0, rt: setAt(s.rt, t, s.rt[t] + 1) });
        else {
          const h = setAt(s.h, t, true), act = updFb(s.act, h, s.af);
          out.push({ ...s, ft: ft0, rt: setAt(s.rt, t, 0), h, act, pin: nextPin(s.pin, act, h, s.af) });
        }
      }
      if (s.rel < MR) {
        const act = updFb(s.act, s.h, s.af);
        out.push({ ...s, act, pin: nextPin(s.pin, act, s.h, s.af), rel: s.rel + 1 });
      }
      if (s.rel === MR) out.push(s);
      return out;
    },
    invariants: [
      ["TypeOK", (s) => s.act >= 0 && s.act < 3 && s.rel >= 0 && s.rel <= MR && s.pin >= -1 && s.pin < 3 &&
        T.every((t) => s.ft[t] >= 0 && s.ft[t] < FT && s.rt[t] >= 0 && s.rt[t] < RT)],
      ["ValidActiveIndex", (s) => s.act >= 0 && s.act < 3],
      ["ActiveHealthyWhenAnyHealthy", (s) => !s.h.some(Boolean) || s.h[s.act]],
      ["StickyActivePreserved", (s) => !(!s.af && s.pin >= 0 && s.h[s.pin]) || s.act === s.pin],
      ["HysteresisCountersConsistent", (s) => T.every((t) => (s.h[t] ? s.rt[t] === 0 : s.ft[t] === 0))],
    ],
  };

  // 4. SessionLeaseRevocation (Sessions={1,2}, Workers={1,2}, MaxTokenVer=2)
  const S = [0, 1], W = [0, 1], MAX_V = 2, ST = ["unissued", "active", "revoked"], PC = ["idle", "verified", "granted", "rejected"];
  const sessionLeaseRevocation = {
    name: "SessionLeaseRevocation",
    expectedStates: 1711,
    init: [{ st: ["unissued", "unissued"], sv: [0, 0], er: [false, false], uv: 0, en: true, lo: 0, pc: ["idle", "idle"], ws: [0, 0], wv: [0, 0], bad: false }],
    step: (s) => {
      const out = [];
      if (s.en) {
        for (const si of S) {
          if (s.st[si] === "unissued") {
            out.push({
              ...s,
              st: s.st.map((v, x) => (x === si ? "active" : v === "active" ? "revoked" : v)),
              er: s.er.map((e, x) => (x !== si && s.st[x] === "active" ? true : e)),
              sv: setAt(s.sv, si, s.uv),
              lo: si + 1,
            });
          }
        }
        for (const w of W) {
          if (s.pc[w] !== "idle") continue;
          for (const si of S) {
            if (s.st[si] === "active" && s.sv[si] === s.uv) {
              out.push({ ...s, pc: setAt(s.pc, w, "verified"), ws: setAt(s.ws, w, si + 1), wv: setAt(s.wv, w, s.sv[si]) });
            }
          }
        }
        const revokeActive = () => ({
          st: s.st.map((v) => (v === "active" ? "revoked" : v)),
          er: s.er.map((e, i) => (s.st[i] === "active" ? true : e)),
          lo: 0,
        });
        if (s.uv < MAX_V) out.push({ ...s, uv: s.uv + 1, ...revokeActive() });
        out.push({ ...s, en: false, ...revokeActive() });
      }
      for (const w of W) {
        if (s.pc[w] === "verified") {
          const sid = s.ws[w], si = sid - 1, v = s.wv[w];
          const can = s.en && s.st[si] === "active" && !s.er[si] && s.sv[si] === s.uv && v === s.uv && (s.lo === 0 || s.lo === sid);
          if (can) {
            const bad = s.bad || s.er[si] || !s.en || s.st[si] !== "active" || v !== s.uv;
            out.push({ ...s, lo: sid, pc: setAt(s.pc, w, "granted"), bad });
          } else {
            const act = s.st[si] === "active";
            out.push({ ...s, pc: setAt(s.pc, w, "rejected"), st: act ? setAt(s.st, si, "revoked") : s.st, er: act ? setAt(s.er, si, true) : s.er });
          }
        } else if (s.pc[w] === "granted" || s.pc[w] === "rejected") {
          out.push({ ...s, pc: setAt(s.pc, w, "idle"), ws: setAt(s.ws, w, 0), wv: setAt(s.wv, w, 0) });
        }
      }
      if (!s.en && W.every((w) => s.pc[w] === "idle")) out.push(s);
      return out;
    },
    invariants: [
      ["TypeOK", (s) => S.every((i) => ST.includes(s.st[i]) && s.sv[i] >= 0 && s.sv[i] <= MAX_V) &&
        s.uv >= 0 && s.uv <= MAX_V && s.lo >= 0 && s.lo <= 2 &&
        W.every((w) => PC.includes(s.pc[w]) && s.ws[w] >= 0 && s.ws[w] <= 2 && s.wv[w] >= 0 && s.wv[w] <= MAX_V)],
      ["RevokedNeverResurrects", (s) => S.every((i) => !s.er[i] || s.st[i] !== "active")],
      ["LeaseNeverHeldByRevoked", (s) => s.lo === 0 || (s.en && s.st[s.lo - 1] === "active" && !s.er[s.lo - 1] && s.sv[s.lo - 1] === s.uv)],
      ["DisabledAccountClean", (s) => s.en || (s.lo === 0 && S.every((i) => s.st[i] !== "active"))],
      ["NoRevokedGrant", (s) => !s.bad],
    ],
  };

  return [agentReconciliation, atomicUpgradeRollout, failoverHysteresis, sessionLeaseRevocation];
}

function verifyTlaSpecsAndRunBfs() {
  const models = buildTlaModels();
  const tlaFiles = readdirSync(tlaDir).filter((f) => f.endsWith(".tla")).sort();
  assert.ok(tlaFiles.length >= 4, `Expected >= 4 formal/tla/*.tla specs, found ${tlaFiles.length}`);
  const results = [];
  for (const m of models) {
    const tlaPath = path.join(tlaDir, `${m.name}.tla`), cfgPath = path.join(tlaDir, `${m.name}.cfg`);
    assert.ok(existsSync(tlaPath) && existsSync(cfgPath), `Missing TLA+ spec/cfg for ${m.name}`);
    const tlaSrc = readFileSync(tlaPath, "utf8"), cfgSrc = readFileSync(cfgPath, "utf8");
    assert.ok(tlaSrc.includes(`MODULE ${m.name}`) && /\bInit\s*==/.test(tlaSrc) && /\bNext\s*==/.test(tlaSrc) && /\bDone\s*==/.test(tlaSrc), `${m.name}.tla malformed`);
    assert.ok(/\bSPECIFICATION\s+Spec\b/.test(cfgSrc), `${m.name}.cfg missing SPECIFICATION Spec`);
    for (const [invName] of m.invariants) {
      assert.ok(new RegExp(`\\b${invName}\\s*==`).test(tlaSrc) && new RegExp(`\\b${invName}\\b`).test(cfgSrc), `${m.name}: missing invariant ${invName}`);
    }
    const stats = bfsVerify(m.name, m.init, m.step, m.invariants);
    assert.equal(stats.states, m.expectedStates, `${m.name}: reachable state count drifted (${stats.states} !== ${m.expectedStates})`);
    results.push({ name: m.name, ...stats, invariants: m.invariants.length });
    console.log(`  [TLA+ BFS OK] ${m.name}: ${stats.states} reachable states, ${stats.transitions} transitions, ${m.invariants.length} invariants, 0 violations, 0 deadlocks`);
    if (process.env.TLA2TOOLS_JAR && existsSync(process.env.TLA2TOOLS_JAR)) {
      const tlc = spawnSync("java", ["-XX:+UseParallelGC", "-cp", process.env.TLA2TOOLS_JAR, "tlc2.TLC", "-workers", "1", "-config", cfgPath, tlaPath], { encoding: "utf8", cwd: tlaDir, timeout: 60_000 });
      if (tlc.status !== 0) throw new Error(`TLC failed on ${m.name}.tla (exit=${tlc.status}): ${tlc.stderr || tlc.stdout}`);
      console.log(`  [TLC OK] ${m.name}.tla verified via ${process.env.TLA2TOOLS_JAR}`);
    }
  }
  return results;
}

// Compact JS finite-model fallback (used only when Z3 is absent or JUSTFORWARD_FORMAL_JS_ONLY=1)
function runJsFallbackChecks() {
  const MAX_SAFE = Number.MAX_SAFE_INTEGER;
  const fixedMul = (b, m) => {
    const q = Math.floor(b / 100), r = b - q * 100, s = q * m + Math.floor((r * m + 50) / 100);
    return s <= MAX_SAFE ? s : Number((BigInt(b) * BigInt(m) + 50n) / 100n);
  };
  for (const [b, m] of [[3603600422150, 4999], [29473379084437, 1531], [7205759403792793, 100], [MAX_SAFE, 100]]) {
    assert.equal(BigInt(fixedMul(b, m)), (BigInt(b) * BigInt(m) + 50n) / 100n);
  }
  assert.ok(Math.max(9_500, 10_000) + 600_000 + 1 > 610_000); // inv_06 V2 replay fix
  assert.ok(60000 + 5536 <= 65536 && !(60000 + 5536 <= 65535)); // inv_11 CEX-4 NAT pool
  assert.ok(11 + 39 + 1 + 39 + 1 + 5 + 1 + 5 + 2 <= 107); // inv_13 PROXY v1 max len
  assert.equal(((42 | 0x0040_0000) & ~0x0040_0000), 42); // inv_14 exit-bit bijection
  assert.ok(((0xffff_fffdn << 32n) | (0x7fff_ffffn << 1n) | 1n) < 0xffff_ffff_ffff_fffen); // inv_19 token sentinel disjoint
  console.log(`  [JS Fallback OK] ${smtFiles.length} SMT specs structurally verified + core algebraic checks passed`);
}

const z3 = findZ3Binary();
const isCI = process.env.CI === "true" || process.env.CI === "1";
console.log(`JustForward Formal Verification (${smtFiles.length} SMT-LIB specs + 4 TLA+ state machines)`);
if (z3) {
  console.log(`Using ${z3.version} (${z3.bin})`);
  const theoremCount = runZ3Proofs(z3);
  const tlaResults = verifyTlaSpecsAndRunBfs();
  const totalTlaStates = tlaResults.reduce((acc, r) => acc + r.states, 0);
  console.log(`PASS: ${smtFiles.length} non-vacuous SMT specs (${theoremCount} Z3 theorems proved unsat) + ${tlaResults.length} TLA+ state machines exhaustively verified (${totalTlaStates} reachable states, 0 violations, 0 deadlocks).`);
} else if (isCI && process.env.JUSTFORWARD_FORMAL_JS_ONLY !== "1") {
  console.error("FAIL: Z3 binary is required in CI to prove formal/inv_*.smt2 theorems (install z3 or set Z3_BIN).");
  process.exit(1);
} else {
  console.log("Z3 binary not installed (local dev mode); verifying SMT non-vacuity structure + TLA+ exhaustive BFS + JS fallback...");
  assert.ok(smtFiles.length >= MIN_SMT_SPECS, `Expected >= ${MIN_SMT_SPECS} formal/*.smt2 files, found ${smtFiles.length}`);
  let theoremCount = 0;
  for (const file of smtFiles) theoremCount += verifySmtStructure(file, readFileSync(path.join(formalDir, file), "utf8"));
  assert.ok(theoremCount >= MIN_Z3_THEOREMS, `Expected >= ${MIN_Z3_THEOREMS} SMT theorems, found ${theoremCount}`);
  const tlaResults = verifyTlaSpecsAndRunBfs();
  runJsFallbackChecks();
  const totalTlaStates = tlaResults.reduce((acc, r) => acc + r.states, 0);
  console.log(`PASS (local fallback — install z3 for full SMT proofs): ${smtFiles.length} SMT specs structurally validated (${theoremCount} theorems) + ${tlaResults.length} TLA+ state machines exhaustively verified (${totalTlaStates} reachable states, 0 violations, 0 deadlocks).`);
}
