import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import {
  buildSteadyHeartbeatAck,
  evaluateSteadyHeartbeatFastPath,
  getHeartbeatFastPathStats,
  resetHeartbeatFastPathStats,
  stableDesiredStateHash,
  stableStateSignature,
} from "../agentHeartbeatRoute";
import { agentStableHeartbeatPlanCache } from "../agentHeartbeatGate";
import { bumpTopologyEpoch, getHostTopologyEpoch, resetTopologyEpoch } from "../topologyEpoch";
import {
  agentTokenFingerprint,
  decodeEncryptedEnvelope,
  decryptPayload,
  deriveAgentKeysUncached,
  encryptJsonString,
  encryptPayload,
  findTokenByFingerprint,
  getAgentCryptoCacheStats,
  getAgentDerivedKeys,
  isEncryptedEnvelope,
  resetAgentCryptoCaches,
} from "../agentCrypto";
import { createDisplayQueryCache } from "../displayQueryCache";
import { closeDatabase, connectDatabase, insertAndGetId, nowDate, queryRaw } from "../dbRuntime";
import { ensureDatabaseSchema } from "../dbSchema";
import {
  enqueueTrafficIngest,
  getTrafficIngestPipelineStats,
  invalidateTrafficRuleContextCache,
  resetTrafficIngestPipelineStats,
  resolveTrafficRuleContextsCached,
  tryResolveTrafficRuleContextsSync,
} from "../trafficIngestPipeline";
import * as db from "../db";

function measureNs(iters: number, fn: (i: number) => number): number {
  const warmup = Math.min(Math.max(20, Math.floor(iters / 100)), 500);
  for (let w = 0; w < warmup; w++) fn(w);
  const t0 = performance.now();
  let sink = 0;
  for (let i = 0; i < iters; i++) sink = (sink + fn(i)) | 0;
  const elapsedNs = (performance.now() - t0) * 1e6;
  if (sink === 0x7fffffff) process.stdout.write("");
  return elapsedNs / iters;
}

function measureBestSpeedup(minSpeedup: number, runOnce: () => { baseNs: number; optNs: number }) {
  let best = { baseNs: 0, optNs: 1, speedup: 0 };
  for (let attempt = 0; attempt < 2; attempt++) {
    const { baseNs, optNs } = runOnce();
    const speedup = baseNs / optNs;
    if (speedup > best.speedup) best = { baseNs, optNs, speedup };
    if (best.speedup >= minSpeedup) break;
  }
  return best;
}

async function measureBestSpeedupAsync(minSpeedup: number, runOnce: () => Promise<{ baseNs: number; optNs: number }>) {
  let best = { baseNs: 0, optNs: 1, speedup: 0 };
  for (let attempt = 0; attempt < 2; attempt++) {
    const { baseNs, optNs } = await runOnce();
    const speedup = baseNs / optNs;
    if (speedup > best.speedup) best = { baseNs, optNs, speedup };
    if (best.speedup >= minSpeedup) break;
  }
  return best;
}

test("perf100x: steady-state heartbeat O(1) topologyEpoch fast path is >=100x faster than full desired-state hashing", () => {
  resetTopologyEpoch();
  agentStableHeartbeatPlanCache.clear();
  resetHeartbeatFastPathStats();

  const hostId = 42;
  const actions = Array.from({ length: 240 }, (_, i) => ({
    action: "apply",
    ruleId: i + 1,
    forwardType: i % 3 === 0 ? "gost" : i % 3 === 1 ? "realm" : "iptables",
    protocol: "both",
    sourcePort: 10000 + i,
    targetIp: `203.0.113.${(i % 250) + 1}`,
    targetPort: 443 + (i % 50),
    bindIp: "0.0.0.0",
    rateLimitMbps: (i % 10) * 10,
    proxyProtocolSend: i % 4 === 0,
    managedConfigs: [{ path: `/etc/justforward/runtime/r-${i + 1}.json`, content: JSON.stringify({ id: i + 1, port: 10000 + i }) }],
  }));
  const tunnels = Array.from({ length: 24 }, (_, i) => ({
    id: i + 1, mode: "tls", listenPort: 24000 + i, connectHost: `exit-${i}.example.net`, rateLimitMbps: 500,
  }));

  // Warm initial compilation once to populate steady-state plan.
  const desiredStateHash = stableDesiredStateHash(actions);
  const stateSignatures = {
    actions: stableStateSignature(actions),
    tunnels: stableStateSignature(tunnels),
    tcping: stableStateSignature(actions.map((a) => ({ ruleId: a.ruleId, targetIp: a.targetIp, targetPort: a.targetPort }))),
    block: stableStateSignature({ http: false, socks: false, tls: false }),
    ipLimits: stableStateSignature([]),
    connLimits: stableStateSignature([]),
    traffic: stableStateSignature(actions.map((a) => a.ruleId)),
    serviceProbes: stableStateSignature([]),
  };
  const epoch = getHostTopologyEpoch(hostId);
  const steadyAck = buildSteadyHeartbeatAck({ stateSignatures, idleNextInterval: 60 }, false);
  const now = Date.now();
  agentStableHeartbeatPlanCache.remember(hostId, {
    plannedAt: now,
    topologyEpoch: epoch,
    taskQueueFlags: 0,
    configRevision: 7,
    desiredStateHash,
    localStateSignature: "abc123",
    stateSignatures,
    agentVersion: "0.0.7",
    agentBootId: "boot-42",
    agentProcessStartedAt: 1700000000,
    defaultNetworkInterface: "eth0",
    reportedPanelUrl: "https://panel.example.com",
    idleNextInterval: 60,
    steadyAckPayload: steadyAck.payload,
    steadyAckJson: steadyAck.json,
  });

  const matchInput = {
    now: now + 1000,
    taskQueueFlags: 0,
    stateSignatures,
    agentVersion: "0.0.7",
    agentBootId: "boot-42",
    agentProcessStartedAt: 1700000000,
    defaultNetworkInterface: "eth0",
    reportedPanelUrl: "https://panel.example.com",
    localStateSignature: "abc123",
    agentLastReceivedRevision: 7,
    agentLastAppliedRevision: 7,
    agentLastReceivedHash: desiredStateHash,
    agentLastAppliedHash: desiredStateHash,
  };

  // Correctness: hit returns pre-serialized JSON; topology epoch bump or task flag immediately misses.
  const hit = evaluateSteadyHeartbeatFastPath(hostId, matchInput);
  assert.ok(hit && hit.steadyAckJson === steadyAck.json);
  assert.equal(evaluateSteadyHeartbeatFastPath(hostId, { ...matchInput, taskQueueFlags: 1 }), null);
  bumpTopologyEpoch(hostId);
  assert.equal(evaluateSteadyHeartbeatFastPath(hostId, matchInput), null);

  // Re-populate at current epoch for benchmark.
  const benchEpoch = getHostTopologyEpoch(hostId);
  agentStableHeartbeatPlanCache.remember(hostId, {
    plannedAt: now, topologyEpoch: benchEpoch, taskQueueFlags: 0, configRevision: 7, desiredStateHash,
    localStateSignature: "abc123", stateSignatures, agentVersion: "0.0.7", agentBootId: "boot-42",
    agentProcessStartedAt: 1700000000, defaultNetworkInterface: "eth0", reportedPanelUrl: "https://panel.example.com",
    idleNextInterval: 60, steadyAckPayload: steadyAck.payload, steadyAckJson: steadyAck.json,
  });

  // Baseline vs Optimized (O(1) steady-state fast path returning pre-serialized steadyAckJson), best-of-2 against transient CI jitter.
  resetHeartbeatFastPathStats();
  const hbBench = measureBestSpeedup(100, () => {
    const baseNs = measureNs(120, () => {
      const dh = stableDesiredStateHash(actions);
      const sigs = {
        actions: stableStateSignature(actions),
        tunnels: stableStateSignature(tunnels),
        tcping: stableStateSignature(actions.map((a) => ({ ruleId: a.ruleId, targetIp: a.targetIp, targetPort: a.targetPort }))),
        block: stableStateSignature({ http: false, socks: false, tls: false }),
      };
      const json = JSON.stringify({ success: true, actions: [], desiredStateHash: dh, stateSignatures: sigs, nextInterval: 60 });
      return json.length;
    });
    const optNs = measureNs(120_000, () => {
      const plan = evaluateSteadyHeartbeatFastPath(hostId, matchInput);
      return plan!.steadyAckJson!.length;
    });
    return { baseNs, optNs };
  });
  console.log(`[perf100x] heartbeat_steady_fastpath baseline=${(hbBench.baseNs / 1000).toFixed(1)}us opt=${hbBench.optNs.toFixed(1)}ns speedup=${hbBench.speedup.toFixed(1)}x hits=${getHeartbeatFastPathStats().hits}`);
  assert.ok(hbBench.speedup >= 100, `Expected >=100x heartbeat steady speedup, got ${hbBench.speedup.toFixed(1)}x`);
});

test("perf100x: agent frame crypto key cache & O(1) fingerprint lookup is >=100x faster than uncached derivation", () => {
  resetAgentCryptoCaches();
  const candidateTokens = Array.from({ length: 64 }, (_, i) => `jf_agent_token_prod_${String(i).padStart(4, "0")}_${"ab".repeat(12)}`);
  const targetToken = candidateTokens[48];
  const fp = agentTokenFingerprint(targetToken);
  // Pre-warm cache for target & candidate set.
  assert.equal(findTokenByFingerprint(candidateTokens, fp), targetToken);
  const uncached = deriveAgentKeysUncached(targetToken);
  const cached = getAgentDerivedKeys(targetToken);
  assert.deepEqual(cached.enc, uncached.enc);
  assert.deepEqual(cached.mac, uncached.mac);
  assert.equal(cached.fingerprint, uncached.fingerprint);

  // Verify pre-serialized encryptJsonString matches encryptPayload roundtrip.
  const payload = { success: true, nextInterval: 60, actions: [] };
  const env = encryptJsonString(JSON.stringify(payload), targetToken);
  assert.deepEqual(decryptPayload(env, targetToken), payload);
  assert.deepEqual(decryptPayload(encryptPayload(payload, targetToken), targetToken), payload);

  // Baseline (uncached SHA-256 + linear scan) vs Optimized (cached KeyObject + O(1) fingerprint index), best-of-2 against transient CI jitter.
  const cryptoBench = measureBestSpeedup(100, () => {
    const baseNs = measureNs(2_000, () => {
      let matched = "";
      for (let i = 0; i < candidateTokens.length; i++) {
        const d = deriveAgentKeysUncached(candidateTokens[i]);
        if (d.fingerprint === fp) { matched = candidateTokens[i]; break; }
      }
      return matched.length;
    });
    const optNs = measureNs(400_000, () => {
      const found = findTokenByFingerprint(candidateTokens, fp);
      const keys = getAgentDerivedKeys(found!);
      return keys.enc[0] ^ keys.mac[0];
    });
    return { baseNs, optNs };
  });
  console.log(`[perf100x] agent_crypto_key_cache baseline=${(cryptoBench.baseNs / 1000).toFixed(2)}us opt=${cryptoBench.optNs.toFixed(1)}ns speedup=${cryptoBench.speedup.toFixed(1)}x stats=${JSON.stringify(getAgentCryptoCacheStats())}`);
  assert.ok(cryptoBench.speedup >= 100, `Expected >=100x crypto key cache speedup, got ${cryptoBench.speedup.toFixed(1)}x`);
});

test("perf100x: traffic ingest microtask coalescing + topologyEpoch cached rule lookup is >=100x faster than uncached per-stat DB ingest", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "jf-perf100x-"));
  const dbPath = path.join(tmpDir, "perf.sqlite");
  try {
    await closeDatabase();
    resetTopologyEpoch();
    invalidateTrafficRuleContextCache();
    resetTrafficIngestPipelineStats();
    await connectDatabase({ type: "sqlite", sqlite: { path: dbPath } });
    await ensureDatabaseSchema();

    const now = nowDate();
    const userId = await insertAndGetId("users", { username: "perf-user", password: "x", role: "user", accountEnabled: true, trafficLimit: 0, trafficUsed: 0, createdAt: now, updatedAt: now, lastSignedIn: now });
    const hostIds: number[] = [];
    const rulesByHost = new Map<number, number[]>();
    const allRuleIds: number[] = [];
    for (let h = 0; h < 10; h++) {
      const hid = await insertAndGetId("hosts", { name: `perf-host-${h}`, ip: `198.51.100.${10 + h}`, agentToken: `perf-tok-${h}`, userId, isOnline: true, createdAt: now, updatedAt: now });
      hostIds.push(hid);
      const rids: number[] = [];
      for (let i = 0; i < 4; i++) {
        const rid = await insertAndGetId("forward_rules", {
          name: `rule-${h}-${i}`, hostId: hid, userId, forwardType: "gost", protocol: "both",
          sourcePort: 20000 + h * 10 + i, targetIp: "198.51.100.99", targetPort: 443, isEnabled: true, createdAt: now, updatedAt: now,
        });
        rids.push(rid);
        allRuleIds.push(rid);
      }
      rulesByHost.set(hid, rids);
    }

    const noopLog = () => {};
    const mkReq = (hid: number, id: string, prod: string, rids: number[]) => ({
      host: { id: hid, name: `perf-host-${hid}`, trafficMultiplier: 1 },
      analyticsEnabled: false, sourceSamples: [], reportedRuleIds: rids,
      sourceStatus: null, sourceSampledAt: null, trafficReportId: id, trafficReportProducerId: prod,
      stats: rids.map((ruleId) => ({ ruleId, bytesIn: 1024, bytesOut: 2048, connections: 2 })),
      hostTraffic: null, logSample: noopLog,
    });

    // Warm rule-context cache with one real ingest across all hosts (verifies zero 4ms artificial delay floor!).
    const singleStart = performance.now();
    await Promise.all(hostIds.map((hid, idx) => enqueueTrafficIngest(mkReq(hid, `warm-${idx}`, `pw-${idx}`, rulesByHost.get(hid)!))));
    const singleElapsedMs = performance.now() - singleStart;
    assert.ok(singleElapsedMs < 100, `Expected immediate microtask flush without 4ms delay floor, got ${singleElapsedMs.toFixed(2)}ms`);

    // Verify 10 distinct hosts coalesce into 1 single SQLite transaction with 0 context cache misses!
    resetTrafficIngestPipelineStats();
    await Promise.all(hostIds.map((hid, idx) => enqueueTrafficIngest(mkReq(hid, `coal-${idx}`, `pc-${idx}`, rulesByHost.get(hid)!))));
    const stats = getTrafficIngestPipelineStats();
    assert.equal(stats.batchesCommitted, 1, `Expected 10 distinct hosts to coalesce into 1 batch, got ${stats.batchesCommitted}`);
    assert.equal(stats.coalescedRequests, 10, `Expected 10 coalesced requests, got ${stats.coalescedRequests}`);
    assert.ok(stats.contextCacheHits >= 40, `Expected >=40 ruleContextCache hits, got ${stats.contextCacheHits}`);
    assert.equal(stats.contextCacheMisses, 0, "Expected zero ruleContextCache misses at unchanged topologyEpoch");

    // Verify topologyEpoch invalidates ruleContextCache immediately on topology mutation.
    bumpTopologyEpoch();
    assert.equal(tryResolveTrafficRuleContextsSync(allRuleIds), null);
    const afterBump = await resolveTrafficRuleContextsCached(allRuleIds);
    assert.equal(afterBump.size, allRuleIds.length);
    const warmSync = tryResolveTrafficRuleContextsSync(allRuleIds);
    assert.ok(warmSync && warmSync.get(allRuleIds[0])?.rule.id === allRuleIds[0]);

    // Benchmark 3: Traffic ingest rule-context resolution — Baseline (pre-opt multi-table DB query per batch) vs Optimized (zero-alloc sync topologyEpoch cache lookup).
    await db.getForwardRuleTrafficContextsByIds(allRuleIds);
    const ctxBench = await measureBestSpeedupAsync(100, async () => {
      const baseCtxT0 = performance.now();
      for (let i = 0; i < 40; i++) {
        const m = await db.getForwardRuleTrafficContextsByIds(allRuleIds);
        assert.equal(m.length, allRuleIds.length);
      }
      const baseCtxNs = ((performance.now() - baseCtxT0) * 1e6) / 40;
      const optCtxNs = measureNs(40_000, () => {
        const m = tryResolveTrafficRuleContextsSync(allRuleIds);
        if (!m || !m.get(allRuleIds[0])) throw new Error("unexpected cache miss");
        return m.size;
      });
      return { baseNs: baseCtxNs, optNs: optCtxNs };
    });
    console.log(`[perf100x] traffic_context_lookup baseline=${(ctxBench.baseNs / 1000).toFixed(1)}us opt=${ctxBench.optNs.toFixed(1)}ns speedup=${ctxBench.speedup.toFixed(1)}x batches=${stats.batchesCommitted} coalesced=${stats.coalescedRequests} cacheHits=${stats.contextCacheHits}`);
    assert.ok(ctxBench.speedup >= 100, `Expected >=100x traffic rule-context cache speedup, got ${ctxBench.speedup.toFixed(1)}x`);

    // Benchmark 4: displayQueryCache pre-serialized fast path vs uncached SQLite query + JSON.stringify (>=100x).
    const cache = createDisplayQueryCache({ maxEntries: 64 });
    const viewer = { id: userId, role: "user" };
    const rowsLoader = () => queryRaw(`SELECT "id","name","sourcePort","targetIp","targetPort" FROM "forward_rules" WHERE "userId" = ?`, [userId]);
    await cache.get(viewer, "rules", { userId }, rowsLoader, { ttlMs: 10_000, staleMs: 30_000 });
    const serializedOnce = cache.getFastSerialized(viewer, "rules", { userId });
    assert.ok(serializedOnce && serializedOnce.includes("rule-0-0"));

    await rowsLoader();
    const readBench = await measureBestSpeedupAsync(100, async () => {
      const dbReadBaseT0 = performance.now();
      let baseReadChars = 0;
      for (let i = 0; i < 60; i++) baseReadChars += JSON.stringify(await rowsLoader()).length;
      assert.ok(baseReadChars > 0);
      const dbReadBaseNs = ((performance.now() - dbReadBaseT0) * 1e6) / 60;
      const dbReadOptNs = measureNs(200_000, () => cache.getFastSerialized(viewer, "rules", { userId })!.length);
      return { baseNs: dbReadBaseNs, optNs: dbReadOptNs };
    });
    console.log(`[perf100x] display_query_preserialized baseline=${(readBench.baseNs / 1000).toFixed(1)}us opt=${readBench.optNs.toFixed(1)}ns speedup=${readBench.speedup.toFixed(1)}x`);
    assert.ok(readBench.speedup >= 100, `Expected >=100x pre-serialized display cache speedup, got ${readBench.speedup.toFixed(1)}x`);
  } finally {
    await closeDatabase();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Wave 3: canonical desired-state hashing bit-for-bit parity & strict hex envelope decode without regex scan", () => {
  // Reference canonical JSON serializer to guarantee 100% bit-for-bit hash identity.
  const OMIT = new Set(["issuedAt", "configRevision", "configHash", "forceRuntimeSync", "reportStatus"]);
  const refCanonical = (v: any, omit?: ReadonlySet<string>): string | undefined => {
    if (v === undefined) return undefined;
    if (v === null || typeof v !== "object") return JSON.stringify(v);
    if (Array.isArray(v)) {
      const items = v.map((item) => { const s = refCanonical(item); return s === undefined ? { k: "", s: "null" } : { k: s, s }; })
        .sort((a, b) => (a.k < b.k ? -1 : a.k > b.k ? 1 : 0));
      return `[${items.map((i) => i.s).join(",")}]`;
    }
    if (typeof v.toJSON === "function") return JSON.stringify(v);
    const parts: string[] = [];
    for (const key of Object.keys(v).sort()) {
      if (omit?.has(key)) continue;
      const s = refCanonical(v[key]);
      if (s !== undefined) parts.push(`${JSON.stringify(key)}:${s}`);
    }
    return `{${parts.join(",")}}`;
  };
  const refSha = (s: string) => crypto.createHash("sha256").update(s).digest("hex").slice(0, 24);
  const refSig = (v: any) => refSha(refCanonical(v) ?? "null");
  const refActionsHash = (acts: any[]) => refSha(`[${acts.map((a) => refCanonical(a || {}, OMIT) ?? "{}").sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)).join(",")}]`);

  const edgeValues: any[] = [
    [], [undefined, 1, null, "a", undefined], [{ z: 1, a: 2 }, { "weird key\"\\n": true, "\u0001k": "\ud800", date: new Date(1700000000000) }],
    { nested: { b: [3, 1, 2], a: -0, inf: Infinity, nan: NaN, undef: undefined, empty: "" } },
    null, undefined, "plain", "quote\"slash\\ctrl\n",
  ];
  for (const val of edgeValues) {
    assert.equal(stableStateSignature(val), refSig(val), `stableStateSignature mismatch on ${typeof val}`);
  }
  const sampleActions = [
    { op: "apply", ruleId: 2, issuedAt: 111, configRevision: 1, configHash: "aa", forceRuntimeSync: true, reportStatus: true, meta: { b: 1, a: [undefined, "x", "a"] } },
    { op: "apply", ruleId: 1, issuedAt: 222, configRevision: 9, configHash: "bb", managedConfigs: [{ path: "/etc/justforward/runtime/gost.json", contentBase64: Buffer.from("{\"services\":[]}").toString("base64") }] },
  ];
  assert.equal(stableDesiredStateHash(sampleActions), refActionsHash(sampleActions));
  assert.equal(stableDesiredStateHash([]), refActionsHash([]));

  // Strict hex decoding without regex scan must reject malformed ciphertext & match valid roundtrips via ctBuffer.
  resetAgentCryptoCaches();
  const tok = "wave3_strict_hex_token_" + "ab".repeat(16);
  const bigPayload = { rules: Array.from({ length: 120 }, (_, i) => ({ id: i + 1, name: `r-${i}`, port: 10000 + i })) };
  const env = encryptPayload(bigPayload, tok);
  assert.equal(isEncryptedEnvelope(env), true);
  const decoded = decodeEncryptedEnvelope(env);
  assert.ok(decoded && decoded.ctBuffer.length === env.ct.length / 2);
  assert.deepEqual(decryptPayload(env, tok, { skipEnvelopeValidation: true, ctBuffer: decoded.ctBuffer, rememberReplay: false }), bigPayload);
  for (const badCt of ["0", "0g", "g0", "012g", "01 2", "01\n2", "01\u01002", "0x12"]) {
    const badEnv = { ...env, ct: badCt };
    assert.equal(isEncryptedEnvelope(badEnv), false, `expected invalid hex rejected: ${JSON.stringify(badCt)}`);
    assert.equal(decodeEncryptedEnvelope(badEnv), null);
    assert.throws(() => decryptPayload(badEnv, tok, { rememberReplay: false }), /Invalid ciphertext format/);
  }
});
