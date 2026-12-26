import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { performance } from "node:perf_hooks";
import express from "express";
import { buildSteadyHeartbeatAck, evaluatePresenceFastPath, evaluateSteadyHeartbeatFastPath, getHeartbeatFastPathStats, getPresenceFastPathStats, registerAgentHeartbeatRoute, resetHeartbeatFastPathStats, resetPresenceFastPathStats, stableDesiredStateHash, stableStateSignature } from "../agentHeartbeatRoute";
import { agentStableHeartbeatPlanCache, bumpTopologyEpoch, getHostTopologyEpoch, resetTopologyEpoch } from "../agentHeartbeatGate";
import { agentTokenFingerprint, decodeEncryptedEnvelope, decryptPayload, deriveAgentKeysUncached, encryptJsonString, encryptPayload, findTokenByFingerprint, getAgentCryptoCacheStats, getAgentDerivedKeys, isEncryptedEnvelope, resetAgentCryptoCaches } from "../agentCrypto";
import { createDisplayQueryCache } from "../displayQueryCache";
import { executeRaw, queryRaw } from "../dbRuntime";
import { enqueueTrafficIngest, getTrafficIngestPipelineStats, resetTrafficIngestPipelineStats, resolveTrafficRuleContextsCached, tryResolveTrafficRuleContextsSync } from "../trafficIngestPipeline";
import { summaryForPeriod } from "../repositories/metricsRepository";
import { getGlobalTopoSnapshot, getGlobalTopoSnapshotStats, mayMatchDownstreamRuleSync, resetGlobalTopoSnapshotStats } from "../ruleChainedTopology";
import * as db from "../db";
import { closeServer, listenTemp, openClonedTestDb, seedHost, seedRule } from "./testFixture";

function measureNs(iters: number, fn: (i: number) => number): number {
  for (let w = 0, n = Math.min(Math.max(20, Math.floor(iters / 100)), 500); w < n; w++) fn(w);
  const t0 = performance.now(); let sink = 0;
  for (let i = 0; i < iters; i++) sink = (sink + fn(i)) | 0;
  if (sink === 0x7fffffff) process.stdout.write("");
  return ((performance.now() - t0) * 1e6) / iters;
}
async function bestSpeedup(min: number, run: () => { baseNs: number; optNs: number } | Promise<{ baseNs: number; optNs: number }>) {
  let best = { baseNs: 0, optNs: 1, speedup: 0 };
  for (let i = 0; i < 2 && best.speedup < min; i++) { const { baseNs, optNs } = await run(), speedup = baseNs / optNs; if (speedup > best.speedup) best = { baseNs, optNs, speedup }; }
  return best;
}

test("perf100x: steady-state heartbeat O(1) topologyEpoch fast path is >=100x faster than full desired-state hashing", async () => {
  resetTopologyEpoch(); agentStableHeartbeatPlanCache.clear(); resetHeartbeatFastPathStats();
  const hostId = 42, actions = Array.from({ length: 240 }, (_, i) => ({ action: "apply", ruleId: i + 1, forwardType: i % 3 === 0 ? "gost" : i % 3 === 1 ? "realm" : "iptables", protocol: "both", sourcePort: 10000 + i, targetIp: `203.0.113.${(i % 250) + 1}`, targetPort: 443 + (i % 50), bindIp: "0.0.0.0", rateLimitMbps: (i % 10) * 10, proxyProtocolSend: i % 4 === 0, managedConfigs: [{ path: `/etc/justforward/runtime/r-${i + 1}.json`, content: JSON.stringify({ id: i + 1, port: 10000 + i }) }] }));
  const tunnels = Array.from({ length: 24 }, (_, i) => ({ id: i + 1, mode: "tls", listenPort: 24000 + i, connectHost: `exit-${i}.example.net`, rateLimitMbps: 500 }));
  const desiredStateHash = stableDesiredStateHash(actions), mkSigs = () => ({ actions: stableStateSignature(actions), tunnels: stableStateSignature(tunnels), tcping: stableStateSignature(actions.map((a) => ({ ruleId: a.ruleId, targetIp: a.targetIp, targetPort: a.targetPort }))), block: stableStateSignature({ http: false, socks: false, tls: false }) });
  const stateSignatures = mkSigs(), now = Date.now(), steadyAck = buildSteadyHeartbeatAck({ stateSignatures, idleNextInterval: 60 }, false);
  const storePlan = (topologyEpoch: number) => agentStableHeartbeatPlanCache.remember(hostId, { plannedAt: now, topologyEpoch, taskQueueFlags: 0, configRevision: 7, desiredStateHash, localStateSignature: "abc123", stateSignatures, agentVersion: "0.0.7", agentBootId: "boot-42", agentProcessStartedAt: 1700000000, defaultNetworkInterface: "eth0", reportedPanelUrl: "https://panel.example.com", idleNextInterval: 60, steadyAckPayload: steadyAck.payload, steadyAckJson: steadyAck.json });
  storePlan(getHostTopologyEpoch(hostId));
  const matchInput = { now: now + 1000, taskQueueFlags: 0, stateSignatures, agentVersion: "0.0.7", agentBootId: "boot-42", agentProcessStartedAt: 1700000000, defaultNetworkInterface: "eth0", reportedPanelUrl: "https://panel.example.com", localStateSignature: "abc123", agentLastReceivedRevision: 7, agentLastAppliedRevision: 7, agentLastReceivedHash: desiredStateHash, agentLastAppliedHash: desiredStateHash };
  assert.ok(evaluateSteadyHeartbeatFastPath(hostId, matchInput)?.steadyAckJson === steadyAck.json);
  assert.equal(evaluateSteadyHeartbeatFastPath(hostId, { ...matchInput, taskQueueFlags: 1 }), null);
  bumpTopologyEpoch(hostId); assert.equal(evaluateSteadyHeartbeatFastPath(hostId, matchInput), null);
  storePlan(getHostTopologyEpoch(hostId)); resetHeartbeatFastPathStats();
  const b = await bestSpeedup(100, () => ({ baseNs: measureNs(120, () => JSON.stringify({ success: true, actions: [], desiredStateHash: stableDesiredStateHash(actions), stateSignatures: mkSigs(), nextInterval: 60 }).length), optNs: measureNs(120_000, () => evaluateSteadyHeartbeatFastPath(hostId, matchInput)!.steadyAckJson!.length) }));
  console.log(`[perf100x] heartbeat_steady_fastpath baseline=${(b.baseNs / 1000).toFixed(1)}us opt=${b.optNs.toFixed(1)}ns speedup=${b.speedup.toFixed(1)}x hits=${getHeartbeatFastPathStats().hits}`);
  assert.ok(b.speedup >= 100);
});

test("perf100x: agent frame crypto key cache & O(1) fingerprint lookup is >=100x faster than uncached derivation", async () => {
  resetAgentCryptoCaches();
  const toks = Array.from({ length: 64 }, (_, i) => `jf_agent_token_prod_${String(i).padStart(4, "0")}_${"ab".repeat(12)}`), target = toks[48], fp = agentTokenFingerprint(target);
  assert.equal(findTokenByFingerprint(toks, fp), target); assert.deepEqual(getAgentDerivedKeys(target).enc, deriveAgentKeysUncached(target).enc);
  const payload = { success: true, nextInterval: 60, actions: [] }; assert.deepEqual(decryptPayload(encryptJsonString(JSON.stringify(payload), target), target), payload);
  const b = await bestSpeedup(100, () => ({ baseNs: measureNs(2_000, () => { for (let i = 0; i < toks.length; i++) if (deriveAgentKeysUncached(toks[i]).fingerprint === fp) return toks[i].length; return 0; }), optNs: measureNs(400_000, () => { const k = getAgentDerivedKeys(findTokenByFingerprint(toks, fp)!); return k.enc[0] ^ k.mac[0]; }) }));
  console.log(`[perf100x] agent_crypto_key_cache baseline=${(b.baseNs / 1000).toFixed(2)}us opt=${b.optNs.toFixed(1)}ns speedup=${b.speedup.toFixed(1)}x stats=${JSON.stringify(getAgentCryptoCacheStats())}`);
  assert.ok(b.speedup >= 100);
});

test("perf100x: traffic ingest coalescing, displayQueryCache, summaryForPeriod, GlobalTopoSnapshot & /api/agent/presence all >=100x", async () => {
  const fx = await openClonedTestDb("jf-perf100x-");
  try {
    resetTrafficIngestPipelineStats(); resetPresenceFastPathStats(); resetGlobalTopoSnapshotStats();
    const userId = fx.adminId, hostIds: number[] = [], rulesByHost = new Map<number, number[]>(), allRuleIds: number[] = [];
    for (let h = 0; h < 10; h++) {
      const hid = await seedHost(userId, { name: `perf-host-${h}`, ip: `198.51.100.${10 + h}`, agentToken: `perf-tok-${h}` }), rids: number[] = [];
      hostIds.push(hid);
      for (let i = 0; i < 4; i++) { const rid = await seedRule(userId, hid, { name: `rule-${h}-${i}`, protocol: "both", sourcePort: 20000 + h * 10 + i, targetIp: "198.51.100.99" }); rids.push(rid); allRuleIds.push(rid); }
      rulesByHost.set(hid, rids);
    }
    const mkReq = (hid: number, id: string, prod: string, rids: number[]) => ({ host: { id: hid, name: `perf-host-${hid}`, trafficMultiplier: 1 }, trafficReportId: id, trafficReportProducerId: prod, stats: rids.map((ruleId) => ({ ruleId, bytesIn: 1024, bytesOut: 2048, connections: 2 })), hostTraffic: null, logSample: () => {} });
    await Promise.all(hostIds.map((hid, i) => enqueueTrafficIngest(mkReq(hid, `warm-${i}`, `pw-${i}`, rulesByHost.get(hid)!))));
    resetTrafficIngestPipelineStats();
    await Promise.all(hostIds.map((hid, i) => enqueueTrafficIngest(mkReq(hid, `coal-${i}`, `pc-${i}`, rulesByHost.get(hid)!))));
    const st = getTrafficIngestPipelineStats(); assert.equal(st.batchesCommitted, 1); assert.equal(st.coalescedRequests, 10); assert.ok(st.contextCacheHits >= 40 && st.contextCacheMisses === 0);
    bumpTopologyEpoch(); assert.equal(tryResolveTrafficRuleContextsSync(allRuleIds), null);
    await resolveTrafficRuleContextsCached(allRuleIds); assert.equal(tryResolveTrafficRuleContextsSync(allRuleIds)?.get(allRuleIds[0])?.rule.id, allRuleIds[0]);

    await db.getForwardRuleTrafficContextsByIds(allRuleIds);
    const ctxB = await bestSpeedup(100, async () => { const t0 = performance.now(); for (let i = 0; i < 40; i++) assert.equal((await db.getForwardRuleTrafficContextsByIds(allRuleIds)).length, allRuleIds.length); return { baseNs: ((performance.now() - t0) * 1e6) / 40, optNs: measureNs(40_000, () => tryResolveTrafficRuleContextsSync(allRuleIds)!.size) }; });
    console.log(`[perf100x] traffic_context_lookup baseline=${(ctxB.baseNs / 1000).toFixed(1)}us opt=${ctxB.optNs.toFixed(1)}ns speedup=${ctxB.speedup.toFixed(1)}x`);
    assert.ok(ctxB.speedup >= 100);

    const cache = createDisplayQueryCache({ maxEntries: 64 }), viewer = { id: userId, role: "user" };
    const rowsLoader = () => queryRaw(`SELECT "id","name","sourcePort","targetIp","targetPort" FROM "forward_rules" WHERE "userId" = ?`, [userId]);
    await cache.get(viewer, "rules", { userId }, rowsLoader, { ttlMs: 10_000, staleMs: 30_000 });
    const readB = await bestSpeedup(100, async () => { const t0 = performance.now(); for (let i = 0; i < 60; i++) JSON.stringify(await rowsLoader()); return { baseNs: ((performance.now() - t0) * 1e6) / 60, optNs: measureNs(200_000, () => cache.getFastSerialized(viewer, "rules", { userId })!.length) }; });
    console.log(`[perf100x] display_query_preserialized baseline=${(readB.baseNs / 1000).toFixed(1)}us opt=${readB.optNs.toFixed(1)}ns speedup=${readB.speedup.toFixed(1)}x`);
    assert.ok(readB.speedup >= 100);

    const nowSec = Math.floor(Date.now() / 1000), startBucket = Math.floor((nowSec - 24 * 3600) / 1800) * 1800, ruleId = allRuleIds[0], hostId = hostIds[0];
    await executeRaw(`DELETE FROM "traffic_stats"`); await executeRaw(`DELETE FROM "traffic_stat_buckets"`);
    await db.withDatabaseTransaction(async () => {
      const bIn = new Map<number, number>(), bOut = new Map<number, number>(), bConn = new Map<number, number>();
      for (let off = 0; off < 90_000; off += 150) {
        const end = Math.min(90_000, off + 150), ph: string[] = [], params: any[] = [];
        for (let i = off; i < end; i++) { const bStart = startBucket + (i % 48) * 1800, bi = 1000 + (i % 500), bo = 2000 + (i % 700); bIn.set(bStart, (bIn.get(bStart) || 0) + bi); bOut.set(bStart, (bOut.get(bStart) || 0) + bo); bConn.set(bStart, (bConn.get(bStart) || 0) + 1); ph.push("(?, ?, ?, ?, 1, ?)"); params.push(ruleId, hostId, bi, bo, bStart + (i % 1750)); }
        await executeRaw(`INSERT INTO "traffic_stats" ("ruleId","hostId","bytesIn","bytesOut","connections","recordedAt") VALUES ${ph.join(",")}`, params);
      }
      for (const [bStart, bi] of bIn) await executeRaw(`INSERT INTO "traffic_stat_buckets" ("bucketStart","bucketMinutes","userId","ruleId","hostId","bytesIn","bytesOut","connections","updatedAt") VALUES (?, 30, ?, ?, ?, ?, ?, ?, ?)`, [bStart, userId, ruleId, hostId, bi, bOut.get(bStart) || 0, bConn.get(bStart) || 0, nowSec]);
      await db.setSetting("trafficStatBucketsBackfilled", "v3");
    });
    const sinceDate = new Date(startBucket * 1000), rawScan = () => queryRaw<{ bytesIn: any; bytesOut: any }>(`SELECT COALESCE(SUM(ts."bytesIn"), 0) AS "bytesIn", COALESCE(SUM(ts."bytesOut"), 0) AS "bytesOut" FROM "traffic_stats" ts INNER JOIN "forward_rules" fr ON fr."id" = ts."ruleId" WHERE ts."recordedAt" >= ? AND fr."userId" = ?`, [startBucket, userId]);
    const [rawRes] = await rawScan(), bRows = await summaryForPeriod({ userId, since: sinceDate });
    assert.equal(bRows.reduce((s, r) => s + r.bytesIn, 0), Number(rawRes.bytesIn)); assert.equal(bRows.reduce((s, r) => s + r.bytesOut, 0), Number(rawRes.bytesOut));
    const perB = await bestSpeedup(100, async () => { const b0 = performance.now(); for (let i = 0; i < 8; i++) await rawScan(); const baseNs = ((performance.now() - b0) * 1e6) / 8, o0 = performance.now(); for (let i = 0; i < 60; i++) await summaryForPeriod({ userId, since: sinceDate }); return { baseNs, optNs: ((performance.now() - o0) * 1e6) / 60 }; });
    console.log(`[perf100x] summaryForPeriod_buckets baseline=${(perB.baseNs / 1000).toFixed(1)}us opt=${(perB.optNs / 1000).toFixed(1)}us speedup=${perB.speedup.toFixed(1)}x`);
    assert.ok(perB.speedup >= 100);

    await getGlobalTopoSnapshot();
    assert.equal(mayMatchDownstreamRuleSync("198.51.100.99", 443), false); assert.equal(mayMatchDownstreamRuleSync("198.51.100.10", 20000), true);
    const topoB = await bestSpeedup(100, async () => { const b0 = performance.now(); for (let i = 0; i < 12; i++) { bumpTopologyEpoch(); await getGlobalTopoSnapshot(); } return { baseNs: ((performance.now() - b0) * 1e6) / 12, optNs: measureNs(200_000, () => (mayMatchDownstreamRuleSync("198.51.100.99", 443) ? 1 : 0)) }; });
    console.log(`[perf100x] global_topo_fast_exit baseline=${(topoB.baseNs / 1000).toFixed(1)}us opt=${topoB.optNs.toFixed(1)}ns speedup=${topoB.speedup.toFixed(1)}x stats=${JSON.stringify(getGlobalTopoSnapshotStats())}`);
    assert.ok(topoB.speedup >= 100);

    const app = express(); app.use(express.json());
    const r = express.Router(); r.use((req, _res, next) => { (req as any).agentToken = "perf-tok-0"; (req as any).agentInstallationId = ""; next(); }); registerAgentHeartbeatRoute(r); app.use(r);
    const srv = await listenTemp(app);
    try { const w = await fetch(`http://127.0.0.1:${srv.port}/api/agent/presence`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ agentBootId: "b0" }) }); assert.equal(w.status, 200); assert.equal(((await w.json()) as any).presence, true); } finally { await closeServer(srv.server); }
    resetPresenceFastPathStats();
    const hit = evaluatePresenceFastPath("perf-tok-0:", Date.now(), false); assert.ok(hit && hit.hostId === hostIds[0] && JSON.parse(hit.json).presence === true);
    const presB = await bestSpeedup(100, async () => { const b0 = performance.now(); for (let i = 0; i < 60; i++) { const h = await db.getHostAgentPresenceById(hostIds[0]); JSON.stringify({ success: true, presence: Boolean(h?.id), nextPresenceInterval: 5 }); } return { baseNs: ((performance.now() - b0) * 1e6) / 60, optNs: measureNs(200_000, () => evaluatePresenceFastPath("perf-tok-0:", Date.now(), false)!.json.length) }; });
    console.log(`[perf100x] presence_fastpath baseline=${(presB.baseNs / 1000).toFixed(1)}us opt=${presB.optNs.toFixed(1)}ns speedup=${presB.speedup.toFixed(1)}x hits=${getPresenceFastPathStats().hits}`);
    assert.ok(presB.speedup >= 100);
  } finally { await fx.cleanup(); }
});

test("Wave 3: canonical desired-state hashing bit-for-bit parity & strict hex envelope decode without regex scan", () => {
  const OMIT = new Set(["issuedAt", "configRevision", "configHash", "forceRuntimeSync", "reportStatus"]);
  const refCanonical = (v: any, omit?: ReadonlySet<string>): string | undefined => {
    if (v === undefined) return undefined;
    if (v === null || typeof v !== "object") return JSON.stringify(v);
    if (Array.isArray(v)) return `[${v.map((item) => { const s = refCanonical(item); return s === undefined ? { k: "", s: "null" } : { k: s, s }; }).sort((a, b) => (a.k < b.k ? -1 : a.k > b.k ? 1 : 0)).map((i) => i.s).join(",")}]`;
    return typeof v.toJSON === "function" ? JSON.stringify(v) : `{${Object.keys(v).sort().flatMap((k) => { if (omit?.has(k)) return []; const s = refCanonical(v[k]); return s !== undefined ? [`${JSON.stringify(k)}:${s}`] : []; }).join(",")}}`;
  };
  const refSha = (s: string) => crypto.createHash("sha256").update(s).digest("hex").slice(0, 24);
  for (const val of [[], [undefined, 1, null, "a", undefined], [{ z: 1, a: 2 }, { "weird key\"\\n": true, date: new Date(1700000000000) }], { nested: { b: [3, 1, 2], a: -0, inf: Infinity, nan: NaN, undef: undefined } }, null, undefined, "plain"]) assert.equal(stableStateSignature(val), refSha(refCanonical(val) ?? "null"));
  const acts = [{ op: "apply", ruleId: 2, issuedAt: 111, configRevision: 1, meta: { b: 1, a: [undefined, "x", "a"] } }, { op: "apply", ruleId: 1, issuedAt: 222, configRevision: 9 }];
  assert.equal(stableDesiredStateHash(acts), refSha(`[${acts.map((a) => refCanonical(a, OMIT) ?? "{}").sort().join(",")}]`));
  assert.equal(stableDesiredStateHash([]), refSha("[]"));
  resetAgentCryptoCaches();
  const tok = "wave3_strict_hex_token_" + "ab".repeat(16), big = { rules: Array.from({ length: 120 }, (_, i) => ({ id: i + 1, name: `r-${i}`, port: 10000 + i })) }, env = encryptPayload(big, tok), decoded = decodeEncryptedEnvelope(env);
  assert.ok(isEncryptedEnvelope(env) && decoded && decoded.ctBuffer.length === env.ct.length / 2);
  assert.deepEqual(decryptPayload(env, tok, { skipEnvelopeValidation: true, ctBuffer: decoded.ctBuffer, rememberReplay: false }), big);
  for (const badCt of ["0", "0g", "g0", "012g", "01 2", "01\n2", "01\u01002", "0x12"]) { assert.equal(isEncryptedEnvelope({ ...env, ct: badCt }), false); assert.throws(() => decryptPayload({ ...env, ct: badCt }, tok, { rememberReplay: false }), /Invalid ciphertext format/); }
});
