import test from "node:test";
import assert from "node:assert/strict";
import { AgentStatusOrderGuard, agentStatusOrderingKey } from "../agentStatusOrdering";
import { allocateGuardBackendPort, compileJustForwardDataplanePlan, nextHostConfigRevision } from "../agentHeartbeatRoute";
import { unmaskJustForwardRuleId } from "../agentStatusRoutes";
import { shouldAccountForwardRuleTraffic } from "../trafficIngestPipeline";
import { AgentTcpingReportGate } from "../agentReportRoutes";
import { buildRuleAgentSelfTestPayload, buildTunnelAgentSelfTestPayload, claimPendingSelfTestsForAgent, compareVersions, generateInstallScript, isAgentUpgradeTargetSatisfied } from "../agentRoutes";
import { combinePortPolicies, isPortAllowedByPolicy, pickAvailablePort, portPolicyFrom } from "../portReservations";
import { clearPanelUrlRollout, evaluateAgentHeartbeatPanelUrl, getPanelUrlRolloutStatus, recordPanelUrlStatus, recordPanelUrlVerification, startPanelUrlRollout } from "../agentPanelUrlRollout";
import { canReuseRecentTunnelLatencySample, combineTunnelRuleLatencySample, tunnelRuleLatencySampleSucceeded } from "../linkLatencyState";
import { isRetryableTransactionConflict, retryTransactionConflicts } from "../dbRuntime";
import { writeMysqlTrafficCounters } from "../repositories/repositoryUtils";
import { describeDatabaseError } from "../databaseHealthState";
import { isLoopbackAddressToken, normalizeAddressToken } from "../ruleChainedTopology";
import { migrateLegacyForwardProtocolsValue } from "../legacyMigrationCli";
import { gostExitSelector, renderRealmTunnelExitToml, selectResolvedTargetIp } from "../forwardProtocols";
import { hashIdempotencyPayload } from "../routers/helpers";
import { createHostTaskStore } from "../boundedCache";
import { arb, assertProperty as sharedAssertProperty, type Arbitrary } from "../../shared/propCheck";

const { int: arbInt, bool: arbBool, oneOf: arbOneOf, array: arbArray, record: arbRecord } = arb;
const assertProperty = <T>(name: string, gen: Arbitrary<T>, pred: (v: T) => boolean | void, runs = 200, seed?: number) => sharedAssertProperty(name, gen, pred, seed === undefined ? { runs } : { runs, seed });

test("bugProperty [BUG-011, BUG-012]: out-of-order status guard & monotonic configRevision", () => {
  assertProperty("BUG-011 status monotonicity", arbArray(arbInt(1_700_000_000_000, 1_700_000_100_000), 2, 24), (timestamps) => {
    const guard = new AgentStatusOrderGuard(), key = agentStatusOrderingKey(7, { ruleId: 101 });
    let watermark = 0;
    for (const ts of timestamps) { const ok = guard.accept(key, ts, ts + 5_000); assert.equal(ok, ts >= watermark); if (ok) watermark = ts; }
  }, 200, 11);
  assertProperty("BUG-012 configRevision monotonic", arbRecord({ floor: arbInt(0, 500), reported: arbInt(0, 500), hashes: arbArray(arbOneOf("h1", "h2", "h3", "h4"), 2, 12) }), ({ floor, reported, hashes }) => {
    const hostId = 900_000 + floor * 17 + reported; let prevRev = 0, prevHash = "";
    for (const h of hashes) { const rev = nextHostConfigRevision(hostId, h, { floorRevision: floor, reportedReceivedRevision: reported }); assert.ok(rev >= Math.max(1, prevRev, floor, reported)); if (prevHash && h !== prevHash) assert.ok(rev > prevRev); prevRev = rev; prevHash = h; }
  }, 200, 12);
});

test("bugProperty [BUG-014 + Z3 #2]: chain single-billing elects unique min-(priority,id) enabled member", () => {
  const memberArb = arbRecord({ id: arbInt(1, 50), ruleId: arbInt(1, 200), priority: arbInt(0, 5), isEnabled: arbOneOf<any>(true, false, 1, 0, "1", "0", "true", "false", undefined) });
  assertProperty("BUG-014 chain single-billing uniqueness", arbArray(memberArb, 1, 10), (rawMembers) => {
    const members = rawMembers.map((m, idx) => ({ ...m, id: (m.id * 13 + idx) % 100 + idx * 100 + 1, ruleId: 1000 + idx })), group = { id: 55, groupMode: "chain", members };
    const enabled = members.filter((m) => ![false, 0, "0", "false"].includes(m.isEnabled)).sort((a, b) => a.priority - b.priority || a.id - b.id);
    let billedCount = 0, billedMemberId: number | null = null;
    for (const m of members) if (shouldAccountForwardRuleTraffic({ id: m.ruleId, forwardGroupId: 55, forwardGroupMemberId: m.id, forwardGroupRuleId: 999 }, group)) { billedCount++; billedMemberId = m.id; }
    if (!enabled.length) assert.equal(billedCount, 0); else { assert.equal(billedCount, 1); assert.equal(billedMemberId, enabled[0].id); }
  }, 250, 14);
});

test("bugProperty [BUG-002, BUG-003]: UDP-only probe method & tcping recovery gate", () => {
  assertProperty("BUG-003 UDP-only & direct rule self-test probe method", arbRecord({ id: arbInt(1, 9999), protocol: arbOneOf("tcp", "udp", "both", "UDP", "TCP"), forwardType: arbOneOf("iptables", "nftables", "gost", "realm", "socat"), sourcePort: arbInt(1024, 65000), targetPort: arbInt(1, 65535) }), (rule) => {
    const payload = buildRuleAgentSelfTestPayload({ id: 500, ruleId: rule.id }, { ...rule, targetIp: "198.51.100.1" });
    if (rule.protocol.toLowerCase() === "udp") { assert.equal(payload.protocol, "udp"); assert.equal(payload.method, "connect"); } else assert.ok(payload.method === "tcp" || payload.method === "connect");
    assert.equal(buildTunnelAgentSelfTestPayload({ id: 501 }, { kind: "tunnel", tunnelId: 9, targetIp: "198.51.100.2", targetPort: 24001 })?.method, "ping_tcp");
  }, 200, 23);
  assertProperty("BUG-002 tcping report gate transition & recovery", arbRecord({ initialLatency: arbInt(100, 800), recoveredLatency: arbInt(5, 45), deltaMs: arbInt(1_000, 50_000) }), ({ initialLatency, recoveredLatency, deltaMs }) => {
    const gate = new AgentTcpingReportGate(300_000, 1_800_000, 256), t0 = 10_000_000, plan = (lat: number | null, to: boolean, ts: number) => gate.plan({ hostId: 1, results: [{ ruleId: 10, latencyMs: lat, isTimeout: to } as any], tunnels: [], forwardGroups: [], services: [] }, ts);
    const p1 = plan(initialLatency, false, t0); assert.equal(p1.results.length, 1); p1.commit();
    assert.equal(plan(initialLatency, false, t0 + deltaMs).results.length, 0);
    const p3 = plan(recoveredLatency, false, t0 + deltaMs + 1000); assert.equal(p3.results.length, 1); p3.commit();
    const p4 = plan(null, true, t0 + deltaMs + 2000); assert.equal(p4.results.length, 1); assert.equal(p4.transitionRuleIds.has(10), true);
  }, 150, 2);
});

test("bugProperty [BUG-020]: port allocation non-collision, policy intersection & orphan self-test skip", async () => {
  assertProperty("BUG-020 port policy & non-colliding allocation", arbRecord({ start: arbInt(10000, 20000), span: arbInt(10, 80), usedOffsets: arbArray(arbInt(0, 79), 0, 20), sequential: arbBool() }), ({ start, span, usedOffsets, sequential }) => {
    const end = start + span, combined = combinePortPolicies(portPolicyFrom({ portRangeStart: start, portRangeEnd: end }), portPolicyFrom({ portRangeStart: start + 2, portRangeEnd: end - 2 }));
    const used = new Set(usedOffsets.map((o) => start + o)), picked = pickAvailablePort(combined, used, { start, end }, { sequential });
    let free = 0; for (let p = start + 2; p <= end - 2; p++) if (!used.has(p)) free++;
    if (free === 0) assert.equal(picked, null); else assert.ok(picked !== null && isPortAllowedByPolicy(picked, combined) && !used.has(picked));
  }, 200, 20);
  assertProperty("BUG-020 guard backend port non-collision", arbArray(arbInt(1, 5000), 1, 20), (ruleIds) => {
    const reserved = new Set<number>([38000, 38001, 54321, 54322]), assigned = new Set<number>();
    for (const rid of new Set(ruleIds)) { const p = allocateGuardBackendPort(rid, reserved); assert.ok(p >= 1024 && p <= 65535 && !assigned.has(p)); assigned.add(p); reserved.add(p); }
  }, 150, 201);
  let marked = 0;
  const claimed = await claimPendingSelfTestsForAgent({ pendingTests: [{ id: 1, ruleId: 999, message: null }, { id: 2, ruleId: 100, message: null }], markRunning: async () => (++marked, true), resolveRule: async (rid) => (rid === 100 ? { id: 100, sourcePort: 10000, targetIp: "1.1.1.1", targetPort: 443, forwardType: "gost", protocol: "tcp" } : null) });
  assert.equal(claimed.length, 1); assert.equal(marked, 1); assert.equal(claimed[0].ruleId, 100);
});

test("bugProperty [BUG-017]: panel URL rollout verify-before-switch & failure backoff", () => {
  assertProperty("BUG-017 rollout verify-before-switch & backoff", arbRecord({ hostCount: arbInt(1, 6), failMask: arbInt(0, 63) }), ({ hostCount, failMask }) => {
    clearPanelUrlRollout();
    const now = 1_750_000_000_000, targetUrl = "https://new-panel.example.com", prevUrl = "https://old-panel.example.com";
    const hosts = Array.from({ length: hostCount }, (_, i) => ({ id: i + 1, name: `h-${i + 1}`, ip: `198.51.100.${i + 1}`, isOnline: true, lastHeartbeat: new Date(now), agentPanelUrlEnabled: true, agentPanelUrl: prevUrl }));
    void startPanelUrlRollout({ targetPanelUrl: targetUrl, previousPanelUrl: prevUrl, hosts, timeoutMs: 30_000, now: () => now, pushPanelUrl: () => true, pushRefresh: () => true, log: () => {} });
    for (let i = 0; i < hostCount; i++) {
      const h = hosts[i], fail = Boolean(failMask & (1 << i));
      assert.equal(recordPanelUrlVerification({ host: h, targetPanelUrl: targetUrl, previousPanelUrl: prevUrl, now }).verifiedPanelUrl, targetUrl);
      recordPanelUrlStatus({ host: h, status: fail ? "failed" : "applied", targetPanelUrl: targetUrl, currentPanelUrl: fail ? prevUrl : targetUrl, ...(fail ? { error: "dial timeout" } : {}), now, log: () => {} });
      assert.equal(evaluateAgentHeartbeatPanelUrl({ host: h, reportedPanelUrl: fail ? prevUrl : targetUrl, configuredPanelUrl: targetUrl, now: now + 1000 }), null);
    }
    const summary = getPanelUrlRolloutStatus();
    assert.equal(summary.counts.applied + summary.counts.failed, hostCount); assert.equal(summary.status, summary.counts.failed === 0 ? "success" : "error");
    clearPanelUrlRollout();
  }, 150, 17);
});

test("bugProperty [BUG-005,007,016,018,022]: latency sum, POSIX quoting, tx retry, MySQL counters & legacy migration", async () => {
  assertProperty("BUG-005 tunnel rule combined latency", arbRecord({ targetLat: arbInt(1, 500), tunnelLat: arbInt(1, 500), targetTimeout: arbBool(), tunnelTimeout: arbBool() }), ({ targetLat, tunnelLat, targetTimeout, tunnelTimeout }) => {
    const now = Date.now(), comb = combineTunnelRuleLatencySample({ targetLatencyMs: targetTimeout ? null : targetLat, targetIsTimeout: targetTimeout, tunnelLatencyMs: tunnelTimeout ? null : tunnelLat, tunnelIsTimeout: tunnelTimeout, tunnelRecordedAt: new Date(now) });
    const ok = tunnelRuleLatencySampleSucceeded(!targetTimeout, comb);
    if (targetTimeout || tunnelTimeout) assert.equal(ok, false); else { assert.equal(ok, true); assert.equal(comb?.latencyMs, targetLat + tunnelLat); }
    assert.equal(canReuseRecentTunnelLatencySample({ sample: { latencyMs: 12, isTimeout: false, recordedAt: new Date(now - 10_000) }, tunnel: { lastTestStatus: "success" }, nowMs: now }), true);
    assert.equal(canReuseRecentTunnelLatencySample({ sample: { latencyMs: null, isTimeout: true, recordedAt: new Date(now - 10_000) }, tunnel: { lastTestStatus: "failed" }, nowMs: now }), false);
  }, 200, 5);
  assertProperty("BUG-007 install script POSIX single-quoting", arbOneOf("https://panel.example.com", "https://a.example.com:54322", "http://198.51.100.1:54322/p'q$(id)", "https://x.io/`whoami`"), (url) => {
    const s = generateInstallScript(url, { defaultToken: "tok'$(rm -rf /)", releaseVersion: "0.0.7" });
    assert.ok(s.includes("PANEL_URL_DEFAULT='") && s.includes("TOKEN_DEFAULT='tok'\\''$(rm -rf /)'") && s.includes("FALLBACK_RELEASE_VERSION=\"${FALLBACK_RELEASE_VERSION:-0.0.6}\""));
  }, 20, 7);
  assertProperty("BUG-022 semver comparison total order", arbRecord({ a: arbInt(0, 9), b: arbInt(0, 20), c: arbInt(0, 20) }), ({ a, b, c }) => {
    const v1 = `${a}.${b}.${c}`, v2 = `${a}.${b}.${c + 1}`;
    assert.equal(compareVersions(v1, v1), 0); assert.equal(compareVersions(v1, v2), -1); assert.equal(compareVersions(v2, v1), 1);
    assert.equal(isAgentUpgradeTargetSatisfied(v2, v1), true); assert.equal(isAgentUpgradeTargetSatisfied(v1, v2), false);
  }, 150, 22);
  for (const code of ["40P01", "40001", "ER_LOCK_DEADLOCK"]) {
    assert.equal(isRetryableTransactionConflict({ code }), true); let attempts = 0;
    assert.equal(await retryTransactionConflicts(async (st) => { if (++attempts < 3) { st.rolledBack = true; throw Object.assign(new Error("conflict"), { code }); } return "committed"; }, true), "committed"); assert.equal(attempts, 3);
  }
  assert.equal(isRetryableTransactionConflict({ errno: 1213 }), true); assert.equal(isRetryableTransactionConflict({ code: "23505" }), false);
  await assert.rejects(() => retryTransactionConflicts(async () => { throw Object.assign(new Error("ambiguous"), { code: "40P01" }); }, true), /ambiguous/);
  assert.equal(describeDatabaseError({ code: "ER_ACCESS_DENIED_ERROR", sqlMessage: "Access denied for 'secret_user'@'10.0.0.5'" })?.message.includes("secret_user"), false);
  const executed: string[] = [];
  await writeMysqlTrafficCounters({ table: "user_traffic_counters", columns: ["userId", "bytesIn", "bytesOut", "updatedAt"], keys: ["userId"], rows: [[20, 100, 200, 1], [10, 50, 60, 1]], add: ["bytesIn", "bytesOut"], replace: ["updatedAt"] }, { query: async () => [{ id: 1, userId: 10 }], execute: async (sql) => { executed.push(sql); } });
  assert.ok(executed.some((s) => s.startsWith("UPDATE `user_traffic_counters`")) && executed.some((s) => s.startsWith("INSERT INTO `user_traffic_counters`") && s.includes("ON DUPLICATE KEY UPDATE")));
  for (const lo of ["127.0.0.1", "127.255.0.1", "::1", "[::1]", "localhost", "LOCALHOST."]) assert.equal(isLoopbackAddressToken(normalizeAddressToken(lo)), true);
  assert.equal(isLoopbackAddressToken(normalizeAddressToken("198.51.100.1")), false);
  const mig1 = migrateLegacyForwardProtocolsValue(JSON.stringify({ gost: true, nginx_tls: true })), mig2 = migrateLegacyForwardProtocolsValue(mig1.migratedValue);
  assert.equal(mig1.state, "pending"); assert.equal(mig2.state, "unchanged"); assert.equal(JSON.parse(mig2.migratedValue!).nginx_stream, true);
});

test("bugProperty [CEX-7, S-02, S-04, stability]: dataplane mode routing, idempotency hash stability, task lease redelivery & sticky DNS/Realm TOML", () => {
  assertProperty("CEX-7 compileJustForwardDataplanePlan mode invariants", arbRecord({ ruleId: arbInt(1, 0x003f_ffff), blockHttp: arbBool(), blockSocks: arbBool(), blockTls: arbBool(), ppRecv: arbBool(), ppSend: arbBool(), crossFamily: arbBool(), loopback: arbBool(), proto: arbOneOf("tcp" as const, "udp" as const, "both" as const) }), (c) => {
    assert.equal(unmaskJustForwardRuleId(c.ruleId | 0x0040_0000), c.ruleId);
    const targetIp = c.loopback ? "127.0.0.1" : c.crossFamily ? "2001:db8::1" : "198.51.100.10";
    const plan = compileJustForwardDataplanePlan({ ruleId: c.ruleId, tunnelId: 0, sourcePort: 20000, protocol: c.proto, targets: [{ resolvedIp: targetIp, port: 443, addr: `${targetIp}:443` }], host: { ipv4: "198.51.100.1", ipv6: "" }, localHostSelfIps: new Set(["198.51.100.1"]), blockHttp: c.blockHttp, blockSocks: c.blockSocks, blockTls: c.blockTls, proxyProtocolReceive: c.ppRecv, proxyProtocolSend: c.ppSend, proxyProtocolVersion: 1, limits: { inMbps: 0, outMbps: 0 }, interfaceName: "", balance: "fallback" });
    const mustSockmap = c.blockHttp || c.blockSocks || c.blockTls || c.ppRecv || c.ppSend || c.crossFamily || c.loopback;
    assert.equal(plan.tcpMode, mustSockmap ? "sockmap" : "tc_l4");
    assert.equal(plan.needsDataplane, (c.proto !== "udp" && mustSockmap) || (c.proto !== "tcp" && (c.crossFamily || c.loopback)));
    assert.equal(plan.guardRule !== null, plan.needsDataplane);
  }, 200, 77);
  assertProperty("S-02 hashIdempotencyPayload canonical invariance", arbRecord({ a: arbInt(0, 65535), b: arbOneOf("tcp", "udp", "both"), c: arbOneOf("req-1", "req-2", "req-3") }), ({ a, b, c }) => {
    assert.equal(hashIdempotencyPayload({ a, b, clientRequestId: c }), hashIdempotencyPayload({ b, a, clientRequestId: "other" }));
    assert.notEqual(hashIdempotencyPayload({ a, b }), hashIdempotencyPayload({ a: a + 1, b }));
  }, 150, 82);
  assertProperty("S-04 createHostTaskStore lease & ack safety", arbRecord({ leaseMs: arbInt(100, 5000), count: arbInt(1, 5) }), ({ leaseMs, count }) => {
    const store = createHostTaskStore<{ id: string }>({ maxHosts: 16, maxPerHost: 10, leaseMs, idOf: (t) => t.id }), t0 = 1_000_000;
    for (let i = 0; i < count; i++) store.enqueue(1, { id: `t-${i}` });
    const taken1 = store.take(1, count, t0); assert.equal(taken1.length, count); assert.equal(store.take(1, count, t0 + Math.floor(leaseMs / 2)).length, 0);
    store.ack(1, [taken1[0].id]);
    const redelivered = store.take(1, count, t0 + leaseMs + 1);
    assert.equal(redelivered.length, count - 1); assert.equal(redelivered.some((t) => t.id === taken1[0].id), false);
  }, 150, 84);
  assert.equal(selectResolvedTargetIp("cdn.example.com", ["203.0.113.2", "203.0.113.1"], { raw: "cdn.example.com", ip: "203.0.113.1" }), "203.0.113.1");
  assert.equal(selectResolvedTargetIp("cdn.example.com", ["203.0.113.3", "203.0.113.4"], { raw: "cdn.example.com", ip: "203.0.113.1" }), "203.0.113.3");
  assert.equal(selectResolvedTargetIp("cdn.example.com", [], { raw: "cdn.example.com", ip: "203.0.113.1" }), "203.0.113.1");
  const tcpOnly = renderRealmTunnelExitToml([{ listenPort: 20001, remoteAddr: "198.51.100.10:443", listenTransport: "tls;servername=www.bing.com", useUdp: false }]);
  const mixed = renderRealmTunnelExitToml([{ listenPort: 20001, remoteAddr: "198.51.100.10:443", listenTransport: "tls;servername=www.bing.com", useUdp: false }, { listenPort: 20002, remoteAddr: "198.51.100.11:51820", useUdp: true }]);
  const block = (toml: string, id: string) => toml.split("[[endpoints]]").find((b) => b.includes(`id = "${id}"`))?.trim();
  assert.equal(block(tcpOnly, "jf-exit-20001"), block(mixed, "jf-exit-20001"));
  assert.ok(mixed.includes("network = { use_udp = false }") && mixed.includes("network = { use_udp = true }"));
  assert.ok(gostExitSelector("fallback").maxFails >= 2 && gostExitSelector("round_robin").maxFails >= 3);
});
