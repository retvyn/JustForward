import test from "node:test";
import assert from "node:assert/strict";
import { AgentStatusOrderGuard, agentStatusOrderingKey } from "../agentStatusOrdering";
import { nextHostConfigRevision, allocateGuardBackendPort } from "../agentHeartbeatRoute";
import { shouldAccountForwardRuleTraffic } from "../trafficIngestPipeline";
import { AgentTcpingReportGate } from "../agentTcpingReportGate";
import { buildRuleAgentSelfTestPayload, buildTunnelAgentSelfTestPayload, claimPendingSelfTestsForAgent, compareVersions, isAgentUpgradeTargetSatisfied } from "../agentRouteUtils";
import { combinePortPolicies, isPortAllowedByPolicy, pickAvailablePort, portPolicyFrom } from "../portPolicy";
import { clearPanelUrlRollout, evaluateAgentHeartbeatPanelUrl, getPanelUrlRolloutStatus, recordPanelUrlStatus, recordPanelUrlVerification, startPanelUrlRollout } from "../agentPanelUrlRollout";
import { generateInstallScript } from "../agentInstallScripts";
import { combineTunnelRuleLatencySample, canReuseRecentTunnelLatencySample, tunnelRuleLatencySampleSucceeded } from "../ruleLatency";
import { isRetryableTransactionConflict, retryTransactionConflicts } from "../transactionRetry";
import { writeMysqlTrafficCounters } from "../mysqlTrafficCounters";
import { describeDatabaseError } from "../databaseHealthState";
import { isLoopbackAddressToken, normalizeAddressToken } from "../ruleChainedTopology";
import { migrateLegacyForwardProtocolsValue } from "../legacyMigration";
import { selectResolvedTargetIp } from "../dnsTargetResolution";
import { renderRealmTunnelExitToml } from "../realmTunnelProtocol";
import { gostExitSelector } from "../tunnelExitStrategy";
import { arb, assertProperty as sharedAssertProperty, type Arbitrary } from "../../shared/propCheck";

const arbInt = arb.int;
const arbBool = arb.bool;
const arbOneOf = arb.oneOf;
const arbArray = arb.array;
const arbRecord = arb.record;
const assertProperty = <T>(name: string, gen: Arbitrary<T>, pred: (v: T) => boolean | void, runs = 250, seed?: number) =>
  sharedAssertProperty(name, gen, pred, seed === undefined ? { runs } : { runs, seed });

test("bugProperty [BUG-011, BUG-012]: out-of-order status guard prevents 等待监听 stall & configRevision never regresses", () => {
  // BUG-011: AgentStatusOrderGuard rejects strictly older issuedAt, always accepts monotonic >= issuedAt.
  assertProperty("BUG-011 status monotonicity", arbArray(arbInt(1_700_000_000_000, 1_700_000_100_000), 2, 24), (timestamps) => {
    const guard = new AgentStatusOrderGuard();
    const key = agentStatusOrderingKey(7, { ruleId: 101 });
    let watermark = 0;
    for (const ts of timestamps) {
      const accepted = guard.accept(key, ts, ts + 5_000);
      if (ts < watermark) assert.equal(accepted, false, `Stale status ts=${ts} < watermark=${watermark} must be rejected`);
      else { assert.equal(accepted, true, `Fresh status ts=${ts} >= watermark=${watermark} must be accepted`); watermark = ts; }
    }
  }, 250, 11);

  // BUG-012: nextHostConfigRevision never regresses below max(current, floor, reported) & strictly increments on hash change.
  assertProperty("BUG-012 configRevision monotonic", arbRecord({
    floor: arbInt(0, 500),
    reported: arbInt(0, 500),
    hashes: arbArray(arbOneOf("h1", "h2", "h3", "h4"), 2, 12),
  }), ({ floor, reported, hashes }) => {
    const hostId = 900_000 + floor * 17 + reported;
    let prevRev = 0, prevHash = "";
    for (const h of hashes) {
      const rev = nextHostConfigRevision(hostId, h, { floorRevision: floor, reportedReceivedRevision: reported });
      assert.ok(rev >= Math.max(1, prevRev, floor, reported), `rev=${rev} regressed`);
      if (prevHash && h !== prevHash) assert.ok(rev > prevRev, `Hash change ${prevHash}->${h} must strictly advance rev`);
      prevRev = rev; prevHash = h;
    }
  }, 250, 12);
});

test("bugProperty [BUG-014 + Z3 #2]: chain single-billing elects unique min-(priority,id) enabled member with strict bool parsing", () => {
  const memberArb = arbRecord({
    id: arbInt(1, 50),
    ruleId: arbInt(1, 200),
    priority: arbInt(0, 5), // Frequent duplicate priorities to stress Z3 #2 tie-breaker!
    isEnabled: arbOneOf<any>(true, false, 1, 0, "1", "0", "true", "false", undefined),
  });

  assertProperty("BUG-014 chain single-billing uniqueness", arbArray(memberArb, 1, 10), (rawMembers) => {
    // Assign unique ruleIds & unique member ids so each member corresponds to a distinct chain hop rule.
    const members = rawMembers.map((m, idx) => ({ ...m, id: (m.id * 13 + idx) % 100 + idx * 100 + 1, ruleId: 1000 + idx }));
    const group = { id: 55, groupMode: "chain", members };
    const isEnabled = (v: any) => v !== false && v !== 0 && v !== "0" && v !== "false";
    const enabled = members.filter((m) => isEnabled(m.isEnabled)).sort((a, b) => a.priority - b.priority || a.id - b.id);

    let billedCount = 0;
    let billedMemberId: number | null = null;
    for (const m of members) {
      const ok = shouldAccountForwardRuleTraffic({ id: m.ruleId, forwardGroupId: 55, forwardGroupMemberId: m.id, forwardGroupRuleId: 999 }, group);
      if (ok) { billedCount += 1; billedMemberId = m.id; }
    }

    if (enabled.length === 0) {
      assert.equal(billedCount, 0, "Disabled chain must bill 0 hops");
    } else {
      assert.equal(billedCount, 1, `Chain must bill exactly 1 hop, got ${billedCount}`);
      assert.equal(billedMemberId, enabled[0].id, "Must bill exact minimum (priority, id) enabled member");
    }
  }, 300, 14);
});

test("bugProperty [BUG-002, BUG-003]: TCP/connect default probe, UDP-only rule probe method & tcping recovery gate", () => {
  assertProperty("BUG-003 UDP-only & direct rule self-test probe method", arbRecord({
    id: arbInt(1, 9999),
    protocol: arbOneOf("tcp", "udp", "both", "UDP", "TCP"),
    forwardType: arbOneOf("iptables", "nftables", "gost", "realm", "socat"),
    sourcePort: arbInt(1024, 65000),
    targetPort: arbInt(1, 65535),
  }), (rule) => {
    const payload = buildRuleAgentSelfTestPayload({ id: 500, ruleId: rule.id }, { ...rule, targetIp: "198.51.100.1" });
    if (rule.protocol.toLowerCase() === "udp") {
      assert.equal(payload.protocol, "udp");
      assert.equal(payload.method, "connect", "UDP-only rule must probe via connect, never tcping/icmp");
    } else {
      assert.ok(payload.method === "tcp" || payload.method === "connect");
    }
    const tunPayload = buildTunnelAgentSelfTestPayload({ id: 501 }, { kind: "tunnel", tunnelId: 9, targetIp: "198.51.100.2", targetPort: 24001 });
    assert.equal(tunPayload?.method, "ping_tcp", "Tunnel probe defaults to ICMP-first with TCP/connect fallback");
  }, 250, 23);

  // BUG-002: Tcping gate suppresses unchanged steady reports inside window, passes status transitions & sharp latency drops immediately.
  assertProperty("BUG-002 tcping report gate transition & recovery", arbRecord({
    initialLatency: arbInt(100, 800),
    recoveredLatency: arbInt(5, 45),
    deltaMs: arbInt(1_000, 50_000),
  }), ({ initialLatency, recoveredLatency, deltaMs }) => {
    const gate = new AgentTcpingReportGate(300_000, 1_800_000, 256);
    const t0 = 10_000_000;
    const p1 = gate.plan({ hostId: 1, results: [{ ruleId: 10, latencyMs: initialLatency, isTimeout: false } as any], tunnels: [], forwardGroups: [], services: [] }, t0);
    assert.equal(p1.results.length, 1);
    p1.commit();

    // Unchanged steady report inside 5min window is suppressed.
    const p2 = gate.plan({ hostId: 1, results: [{ ruleId: 10, latencyMs: initialLatency, isTimeout: false } as any], tunnels: [], forwardGroups: [], services: [] }, t0 + deltaMs);
    assert.equal(p2.results.length, 0);

    // Sharp latency recovery (>=50ms -> <=50% and drop >=35ms) bypasses steady throttle immediately.
    const p3 = gate.plan({ hostId: 1, results: [{ ruleId: 10, latencyMs: recoveredLatency, isTimeout: false } as any], tunnels: [], forwardGroups: [], services: [] }, t0 + deltaMs + 1000);
    assert.equal(p3.results.length, 1);
    p3.commit();

    // Transition from online -> timeout always emits immediately.
    const p4 = gate.plan({ hostId: 1, results: [{ ruleId: 10, latencyMs: null, isTimeout: true } as any], tunnels: [], forwardGroups: [], services: [] }, t0 + deltaMs + 2000);
    assert.equal(p4.results.length, 1);
    assert.equal(p4.transitionRuleIds.has(10), true);
  }, 200, 2);
});

test("bugProperty [BUG-020]: port allocation/reservation never collides, respects policy intersection & orphan self-tests ignored", async () => {
  assertProperty("BUG-020 port policy & non-colliding allocation", arbRecord({
    start: arbInt(10000, 20000),
    span: arbInt(10, 80),
    usedOffsets: arbArray(arbInt(0, 79), 0, 20),
    sequential: arbBool(),
  }), ({ start, span, usedOffsets, sequential }) => {
    const end = start + span;
    const p1 = portPolicyFrom({ portRangeStart: start, portRangeEnd: end });
    const p2 = portPolicyFrom({ portRangeStart: start + 2, portRangeEnd: end - 2 });
    const combined = combinePortPolicies(p1, p2);
    const used = new Set(usedOffsets.map((o) => start + o));
    const picked = pickAvailablePort(combined, used, { start, end }, { sequential });
    const totalAllowed = Math.max(0, (end - 2) - (start + 2) + 1);
    let freeCount = 0;
    for (let p = start + 2; p <= end - 2; p++) if (!used.has(p)) freeCount++;
    if (freeCount === 0) {
      assert.equal(picked, null);
    } else {
      assert.ok(picked !== null && isPortAllowedByPolicy(picked, combined) && !used.has(picked));
      assert.ok(totalAllowed > 0);
    }
  }, 250, 20);

  // Guard backend port allocator never collides with reserved set.
  assertProperty("BUG-020 guard backend port non-collision", arbArray(arbInt(1, 5000), 1, 20), (ruleIds) => {
    const reserved = new Set<number>([38000, 38001, 54321, 54322]);
    const assigned = new Set<number>();
    for (const rid of new Set(ruleIds)) {
      const p = allocateGuardBackendPort(rid, reserved);
      assert.ok(p >= 1024 && p <= 65535);
      assert.equal(assigned.has(p), false, `Duplicate guard port ${p}`);
      assigned.add(p);
      reserved.add(p);
    }
  }, 200, 201);

  // Orphan self-tests referencing deleted rules are never claimed or marked running.
  let marked = 0;
  const claimed = await claimPendingSelfTestsForAgent({
    pendingTests: [{ id: 1, ruleId: 999, message: null }, { id: 2, ruleId: 100, message: null }],
    markRunning: async () => { marked += 1; return true; },
    resolveRule: async (rid) => (rid === 100 ? { id: 100, sourcePort: 10000, targetIp: "1.1.1.1", targetPort: 443, forwardType: "gost", protocol: "tcp" } : null),
  });
  assert.equal(claimed.length, 1);
  assert.equal(marked, 1);
  assert.equal(claimed[0].ruleId, 100);
});

test("bugProperty [BUG-017]: panel URL anti-drift rollout verifies before switch, rolls back failures & suppresses backoff storms", async () => {
  assertProperty("BUG-017 rollout verify-before-switch & backoff", arbRecord({
    hostCount: arbInt(1, 6),
    failMask: arbInt(0, 63),
  }), ({ hostCount, failMask }) => {
    clearPanelUrlRollout();
    let now = 1_750_000_000_000;
    const targetUrl = "https://new-panel.example.com";
    const prevUrl = "https://old-panel.example.com";
    const hosts = Array.from({ length: hostCount }, (_, i) => ({
      id: i + 1, name: `h-${i + 1}`, ip: `198.51.100.${i + 1}`, isOnline: true, lastHeartbeat: new Date(now),
      agentPanelUrlEnabled: true, agentPanelUrl: prevUrl,
    }));
    const pushed: number[] = [];
    void startPanelUrlRollout({ targetPanelUrl: targetUrl, previousPanelUrl: prevUrl, hosts, timeoutMs: 30_000, now: () => now, pushPanelUrl: (hid) => { pushed.push(hid); return true; }, pushRefresh: () => true, log: () => {} });

    for (let i = 0; i < hostCount; i++) {
      const h = hosts[i];
      const willFail = Boolean(failMask & (1 << i));
      const v = recordPanelUrlVerification({ host: h, targetPanelUrl: targetUrl, previousPanelUrl: prevUrl, now });
      assert.equal(v.success, true);
      assert.equal(v.verifiedPanelUrl, targetUrl);
      if (willFail) {
        recordPanelUrlStatus({ host: h, status: "failed", targetPanelUrl: targetUrl, currentPanelUrl: prevUrl, error: "dial timeout", now, log: () => {} });
        // Failed host enters backoff so immediate heartbeat must NOT drift/re-push aggressively.
        assert.equal(evaluateAgentHeartbeatPanelUrl({ host: h, reportedPanelUrl: prevUrl, configuredPanelUrl: targetUrl, now: now + 1000 }), null);
      } else {
        recordPanelUrlStatus({ host: h, status: "applied", targetPanelUrl: targetUrl, currentPanelUrl: targetUrl, now, log: () => {} });
        // Already converged host gets no redundant directive.
        assert.equal(evaluateAgentHeartbeatPanelUrl({ host: h, reportedPanelUrl: targetUrl, configuredPanelUrl: targetUrl, now: now + 1000 }), null);
      }
    }
    const summary = getPanelUrlRolloutStatus();
    assert.equal(summary.counts.applied + summary.counts.failed, hostCount);
    assert.equal(summary.status, summary.counts.failed === 0 ? "success" : "error");
    clearPanelUrlRollout();
  }, 200, 17);
});

test("bugProperty [BUG-005, BUG-007, BUG-016, BUG-018, BUG-022]: latency sum/timeout, install script quoting, tx retry, MySQL counter batch & legacy migration", async () => {
  // BUG-005: Combined tunnel+target latency never treats timeout as success and sums RTT accurately.
  assertProperty("BUG-005 tunnel rule combined latency", arbRecord({
    targetLat: arbInt(1, 500),
    tunnelLat: arbInt(1, 500),
    targetTimeout: arbBool(),
    tunnelTimeout: arbBool(),
  }), ({ targetLat, tunnelLat, targetTimeout, tunnelTimeout }) => {
    const now = Date.now();
    const combined = combineTunnelRuleLatencySample({
      targetLatencyMs: targetTimeout ? null : targetLat, targetIsTimeout: targetTimeout,
      tunnelLatencyMs: tunnelTimeout ? null : tunnelLat, tunnelIsTimeout: tunnelTimeout, tunnelRecordedAt: new Date(now),
    });
    const ok = tunnelRuleLatencySampleSucceeded(!targetTimeout, combined);
    if (targetTimeout || tunnelTimeout) assert.equal(ok, false);
    else { assert.equal(ok, true); assert.equal(combined?.latencyMs, targetLat + tunnelLat); }
    assert.equal(canReuseRecentTunnelLatencySample({ sample: { latencyMs: 12, isTimeout: false, recordedAt: new Date(now - 10_000) }, tunnel: { lastTestStatus: "success" }, nowMs: now }), true);
    assert.equal(canReuseRecentTunnelLatencySample({ sample: { latencyMs: null, isTimeout: true, recordedAt: new Date(now - 10_000) }, tunnel: { lastTestStatus: "failed" }, nowMs: now }), false);
  }, 250, 5);

  // BUG-007 & BUG-022: Install script safely single-quotes arbitrary tokens/URLs and respects version comparisons.
  assertProperty("BUG-007 install script POSIX single-quoting", arbOneOf(
    "https://panel.example.com", "https://a.example.com:54322", "http://198.51.100.1:54322/p'q$(id)", "https://x.io/`whoami`",
  ), (panelUrl) => {
    const script = generateInstallScript(panelUrl, { defaultToken: "tok'$(rm -rf /)", releaseVersion: "0.0.7" });
    assert.ok(script.includes("PANEL_URL_DEFAULT='"), "PANEL_URL_DEFAULT must be single-quoted");
    assert.ok(script.includes("TOKEN_DEFAULT='tok'\\''$(rm -rf /)'"), "Single quotes inside token must be POSIX-escaped");
    assert.ok(script.includes("FALLBACK_RELEASE_VERSION=\"${FALLBACK_RELEASE_VERSION:-0.0.6}\""), "Previous fallback release version computed");
  }, 40, 7);

  assertProperty("BUG-022 semver comparison total order", arbRecord({
    a: arbInt(0, 9), b: arbInt(0, 20), c: arbInt(0, 20),
  }), ({ a, b, c }) => {
    const v1 = `${a}.${b}.${c}`, v2 = `${a}.${b}.${c + 1}`;
    assert.equal(compareVersions(v1, v1), 0);
    assert.equal(compareVersions(v1, v2), -1);
    assert.equal(compareVersions(v2, v1), 1);
    assert.equal(isAgentUpgradeTargetSatisfied(v2, v1), true);
    assert.equal(isAgentUpgradeTargetSatisfied(v1, v2), false);
  }, 200, 22);

  // BUG-016: Transaction conflict retry retries retryable deadlocks/serialization failures & never retries unrolled-back/non-retryable errors.
  for (const code of ["40P01", "40001", "ER_LOCK_DEADLOCK"]) {
    assert.equal(isRetryableTransactionConflict({ code }), true);
    let attempts = 0;
    const out = await retryTransactionConflicts(async (state) => {
      attempts++;
      if (attempts < 3) { state.rolledBack = true; throw Object.assign(new Error("conflict"), { code }); }
      return "committed";
    }, true);
    assert.equal(out, "committed");
    assert.equal(attempts, 3);
  }
  assert.equal(isRetryableTransactionConflict({ errno: 1213 }), true);
  assert.equal(isRetryableTransactionConflict({ code: "23505" }), false);
  await assert.rejects(() => retryTransactionConflicts(async () => { throw Object.assign(new Error("ambiguous"), { code: "40P01" }); }, true), /ambiguous/);
  assert.equal(describeDatabaseError({ code: "ER_ACCESS_DENIED_ERROR", sqlMessage: "Access denied for 'secret_user'@'10.0.0.5' (using password: YES)" })?.message.includes("secret_user"), false);

  // BUG-016: MySQL traffic counter batch deterministic sorting & update/insert split.
  const executed: string[] = [];
  await writeMysqlTrafficCounters({
    table: "user_traffic_counters", columns: ["userId", "bytesIn", "bytesOut", "updatedAt"], keys: ["userId"],
    rows: [[20, 100, 200, 1], [10, 50, 60, 1]], add: ["bytesIn", "bytesOut"], replace: ["updatedAt"],
  }, {
    query: async () => [{ id: 1, userId: 10 }],
    execute: async (sql) => { executed.push(sql); },
  });
  assert.ok(executed.some((s) => s.startsWith("UPDATE `user_traffic_counters`")));
  assert.ok(executed.some((s) => s.startsWith("INSERT INTO `user_traffic_counters`") && s.includes("ON DUPLICATE KEY UPDATE")));

  // BUG-018: Address token normalization & loopback detection + legacy forwardProtocols migration idempotence.
  for (const lo of ["127.0.0.1", "127.255.0.1", "::1", "[::1]", "localhost", "LOCALHOST."]) {
    assert.equal(isLoopbackAddressToken(normalizeAddressToken(lo)), true, `Expected loopback: ${lo}`);
  }
  assert.equal(isLoopbackAddressToken(normalizeAddressToken("198.51.100.1")), false);
  const mig1 = migrateLegacyForwardProtocolsValue(JSON.stringify({ gost: true, nginx_tls: true }));
  assert.equal(mig1.state, "pending");
  const mig2 = migrateLegacyForwardProtocolsValue(mig1.migratedValue);
  assert.equal(mig2.state, "unchanged");
  assert.equal(JSON.parse(mig2.migratedValue!).nginx_stream, true);
});

test("stability regression: sticky multi-IP DNS, per-endpoint Realm exit UDP isolation & resilient GOST exit maxFails", () => {
  // Multi-IP / CDN round-robin answers must keep cached IP sticky while still present.
  assert.equal(
    selectResolvedTargetIp("cdn.example.com", ["203.0.113.2", "203.0.113.1"], { raw: "cdn.example.com", ip: "203.0.113.1" }),
    "203.0.113.1",
  );
  // Once the cached IP disappears from DNS, switch immediately to the fresh answer.
  assert.equal(
    selectResolvedTargetIp("cdn.example.com", ["203.0.113.3", "203.0.113.4"], { raw: "cdn.example.com", ip: "203.0.113.1" }),
    "203.0.113.3",
  );
  // Transient DNS failure falls back to cached IP.
  assert.equal(
    selectResolvedTargetIp("cdn.example.com", [], { raw: "cdn.example.com", ip: "203.0.113.1" }),
    "203.0.113.1",
  );

  // Realm exit TOML must emit explicit stable IDs and per-endpoint use_udp so adding a UDP
  // endpoint never flips global use_udp or forces existing TCP endpoints to stop and rebind.
  const tcpOnly = renderRealmTunnelExitToml([
    { listenPort: 20001, remoteAddr: "198.51.100.10:443", listenTransport: "tls;servername=www.bing.com", useUdp: false },
  ]);
  const mixed = renderRealmTunnelExitToml([
    { listenPort: 20001, remoteAddr: "198.51.100.10:443", listenTransport: "tls;servername=www.bing.com", useUdp: false },
    { listenPort: 20002, remoteAddr: "198.51.100.11:51820", useUdp: true },
  ]);
  assert.ok(tcpOnly.includes("use_udp = false"));
  assert.ok(mixed.includes("use_udp = false"));
  assert.ok(tcpOnly.includes('id = "jf-exit-20001"'));
  assert.ok(mixed.includes('id = "jf-exit-20001"'));
  assert.ok(mixed.includes('network = { use_udp = false }'));
  assert.ok(mixed.includes('network = { use_udp = true }'));
  assert.ok(mixed.includes("tcp_timeout = 10") && mixed.includes("udp_timeout = 60") && mixed.includes("tcp_keepalive = 30") && mixed.includes("tcp_keepalive_probe = 5"));
  // The existing endpoint block for port 20001 must remain byte-for-byte identical.
  const extractBlock = (toml: string, id: string) => toml.split("[[endpoints]]").find((b) => b.includes(`id = "${id}"`))?.trim();
  assert.equal(extractBlock(tcpOnly, "jf-exit-20001"), extractBlock(mixed, "jf-exit-20001"));

  // GOST exit selector must tolerate transient single-packet blips (maxFails >= 2).
  assert.ok(gostExitSelector("fallback").maxFails >= 2);
  assert.ok(gostExitSelector("round_robin").maxFails >= 3);
});
