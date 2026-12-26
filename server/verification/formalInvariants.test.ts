import assert from "node:assert/strict";
import test from "node:test";
import { applyTrafficMultiplier } from "../../shared/trafficMultiplier";
import { arb, assertProperty, runCommands, type Command } from "../../shared/propCheck";
import { isAgentRoutePath, normalizeRoutePath } from "../backendListener";
import { AgentStatusOrderGuard, agentStatusOrderingKey } from "../agentStatusOrdering";
import { nextHostConfigRevision } from "../agentHeartbeatRoute";
import { unmaskJustForwardRuleId } from "../agentStatusRoutes";
import { clearHostPortReservationsForTest, tryReserveHostPort, type HostPortReservation } from "../portReservations";
import { clearRuleQuotaReservationsForTest, reserveRuleCreateQuota } from "../ruleQuotaReservations";
import { consumeAgentAuthChallenge, issueAgentAuthChallenge, resetAgentAuthChallengesForTests } from "../agentAuthChallenge";
import { clearPanelUrlRollout, evaluateAgentHeartbeatPanelUrl, getPanelUrlRolloutStatus, recordPanelUrlStatus, startPanelUrlRollout } from "../agentPanelUrlRollout";
import { claimAgentTrafficReport, getHostTraffic, recordHostTrafficSamplesBatch } from "../repositories/metricsRepository";
import { cleanExpiredApiIdempotencyKeys, withApiIdempotency } from "../routers/helpers";
import { createAuthSession, getActiveAuthSession, revokeUserAuthSessions } from "../repositories/sessionRepository";
import { AuthCaptchaService } from "../authCaptcha";
import { openClonedTestDb, seedHost } from "./testFixture";

test("code-coupled formal invariants: INV-01 dual-port surface disjointness", () => {
  for (const p of ["/api/agent/heartbeat", "/api/agent/presence", "/api/agent/register", "/api/sync", "/api/stream", "/API/AGENT//Heartbeat?x=1"]) assert.equal(isAgentRoutePath(p), true, `${p} (norm=${normalizeRoutePath(p)})`);
  for (const p of ["/api/trpc/auth.me", "/", "/rules", "/assets/app.js", "/api/agentx", "/api/syncx"]) assert.equal(isAgentRoutePath(p), false, p);
});

test("code-coupled formal invariants: INV-02 traffic multiplier exactness & monotonicity on real implementation", () => {
  for (const [b, m] of [[0, 1], [1, 5000], [3603600422150, 4999], [29473379084437, 1531], [7205759403792793, 100]]) assert.equal(applyTrafficMultiplier(b, m), Number((BigInt(b) * BigInt(m) + 50n) / 100n));
  assertProperty("INV-02 real applyTrafficMultiplier monotonicity & 1x identity", arb.tuple(arb.int(0, 1_000_000_000), arb.int(0, 1_000_000), arb.int(1, 5000)), ([base, delta, mul]) => {
    assert.equal(applyTrafficMultiplier(base, 100), base); assert.ok(applyTrafficMultiplier(base + delta, mul) >= applyTrafficMultiplier(base, mul));
  }, { runs: 200 });
});

test("code-coupled formal invariants: INV-03 stateful port+protocol reservation (disjoint TCP/UDP sharing) & quota exclusion", async () => {
  type Slot = { tcp: HostPortReservation | null; udp: HostPortReservation | null; list: HostPortReservation[] };
  type Model = { held: Map<string, Slot> };
  const reserveCmd = arb.map(arb.tuple(arb.oneOf(1, 2), arb.oneOf(8080, 8081, 8082), arb.oneOf("tcp" as const, "udp" as const, "both" as const)), ([hostId, port, proto]): Command<Model, null> => ({
    name: `reserve(${hostId},${port},${proto})`,
    run(model) {
      const key = `${hostId}:${port}`, slot = model.held.get(key) ?? { tcp: null, udp: null, list: [] }, needsTcp = proto !== "udp", needsUdp = proto !== "tcp", res = tryReserveHostPort(hostId, port, proto);
      if ((needsTcp && slot.tcp) || (needsUdp && slot.udp)) { assert.equal(res, null); return; }
      assert.ok(res !== null); if (needsTcp) slot.tcp = res; if (needsUdp) slot.udp = res; slot.list.push(res); model.held.set(key, slot);
    },
  }));
  const releaseCmd = arb.map(arb.tuple(arb.oneOf(1, 2), arb.oneOf(8080, 8081, 8082)), ([hostId, port]): Command<Model, null> => ({
    name: `release(${hostId},${port})`,
    run(model) {
      const key = `${hostId}:${port}`, slot = model.held.get(key); if (!slot?.list.length) return;
      const r = slot.list.pop()!; r.release(); r.release();
      if (slot.tcp === r) slot.tcp = null; if (slot.udp === r) slot.udp = null; if (!slot.tcp && !slot.udp) model.held.delete(key);
    },
  }));
  try { assertProperty("INV-03 stateful host port+protocol reservation model", arb.commands([reserveCmd, releaseCmd], 4, 24), (cmds) => { clearHostPortReservationsForTest(); runCommands(() => ({ model: { held: new Map() }, real: null }), cmds); }, { runs: 150 }); } finally { clearHostPortReservationsForTest(); }
  clearRuleQuotaReservationsForTest();
  try {
    let dbCount = 1; const maxRules = 3, take = () => reserveRuleCreateQuota({ userId: 77, maxRules, maxPorts: maxRules, getRuleCount: async () => dbCount, getPortCount: async () => dbCount });
    const granted = (await Promise.allSettled(Array.from({ length: 6 }, take))).filter((a): a is PromiseFulfilledResult<{ release: () => Promise<void> }> => a.status === "fulfilled");
    assert.equal(granted.length, maxRules - dbCount);
    for (const g of granted) { await g.value.release(); await g.value.release(); }
    dbCount = 0; await (await take()).release();
  } finally { clearRuleQuotaReservationsForTest(); }
});

test("code-coupled formal invariants: INV-04 status monotonicity, INV-06 V2 challenge skew & INV-09 rollout rollback", async () => {
  const baseNow = 1_750_000_000_000, key = agentStatusOrderingKey(11, { ruleId: 202 });
  const emitCmd = arb.map(arb.int(-10_000, 10_000), (offset): Command<{ watermark: number; now: number }, AgentStatusOrderGuard> => ({
    name: `status(${offset})`,
    run(model, guard) { const ts = baseNow + offset, ok = guard.accept(key, ts, model.now); assert.equal(ok, ts >= model.watermark); if (ok) model.watermark = ts; },
  }));
  assertProperty("INV-04 stateful AgentStatusOrderGuard monotonicity", arb.commands([emitCmd], 3, 25), (cmds) => { runCommands(() => ({ model: { watermark: 0, now: baseNow + 20_000 }, real: new AgentStatusOrderGuard() }), cmds); }, { runs: 150 });
  let hostCounter = 80_000;
  assertProperty("INV-04 nextHostConfigRevision non-regression", arb.tuple(arb.int(0, 10_000), arb.int(0, 10_000), arb.bool()), ([floor, reported, sameHash]) => {
    const next = nextHostConfigRevision(hostCounter++, "sig-a", { floorRevision: floor, reportedReceivedRevision: reported, reportedReceivedHash: sameHash ? "sig-a" : "sig-old", reportedAppliedHash: sameHash ? "sig-a" : "sig-old" });
    assert.ok(next >= Math.max(floor, reported, 1)); if (!sameHash && Math.max(floor, reported) > 0) assert.ok(next > Math.max(floor, reported));
  }, { runs: 200 });
  resetAgentAuthChallengesForTests();
  try { const issuedAt = 1_750_000_010_000, ch = issueAgentAuthChallenge(issuedAt); assert.equal(consumeAgentAuthChallenge(ch, issuedAt - 500), true); assert.equal(consumeAgentAuthChallenge(ch, issuedAt + 599_500), false); assert.equal(consumeAgentAuthChallenge(ch, issuedAt + 600_000), false); } finally { resetAgentAuthChallengesForTests(); }
  const hostId = 9009; clearPanelUrlRollout();
  try {
    const now = 1_750_000_000_000, hostObj = { id: hostId, name: "edge-1", isOnline: true }, oldUrl = "https://old-panel.example.com", newUrl = "https://new-panel.example.com";
    const rollout = await startPanelUrlRollout({ targetPanelUrl: newUrl, previousPanelUrl: oldUrl, hosts: [hostObj], now: () => now, pushPanelUrl: () => true, pushRefresh: () => true, log: () => {} });
    assert.equal(evaluateAgentHeartbeatPanelUrl({ host: hostObj, reportedPanelUrl: oldUrl, configuredPanelUrl: newUrl, now })?.rolloutId, rollout.rolloutId);
    recordPanelUrlStatus({ host: hostObj, rolloutId: rollout.rolloutId || undefined, status: "failed", currentPanelUrl: oldUrl, targetPanelUrl: newUrl, error: "dial tcp timeout", now: now + 1000, log: () => {} });
    assert.equal(getPanelUrlRolloutStatus().hosts.find((h) => h.hostId === hostId)?.currentPanelUrl, oldUrl);
    assert.equal(evaluateAgentHeartbeatPanelUrl({ host: hostObj, reportedPanelUrl: oldUrl, configuredPanelUrl: newUrl, now: now + 2000 }), null);
  } finally { clearPanelUrlRollout(); }
});

test("code-coupled formal invariants: INV-14 eBPF ruleId exit-bit bijection (CEX-7)", () => {
  assertProperty("INV-14 22-bit ruleId exit-bit unmask bijection", arb.int(1, 0x003f_ffff), (baseId) => { assert.equal(unmaskJustForwardRuleId(baseId), baseId); assert.equal(unmaskJustForwardRuleId(baseId | 0x0040_0000), baseId); }, { runs: 250 });
  for (const invalid of [0, -1, 0x0080_0000, 0x0100_0000, NaN, 1.5]) assert.equal(unmaskJustForwardRuleId(invalid), 0);
});

test("code-coupled formal invariants: INV-16 (S-01), INV-17 (S-02) & INV-20 (CEX-8/CAPTCHA) on live SQLite", async () => {
  const fx = await openClonedTestDb("jf-inv-");
  try {
    const hostId = await seedHost(fx.adminId, { name: "inv-host", ip: "198.51.100.1", agentToken: "inv-tok" });
    assert.equal(await claimAgentTrafficReport(hostId, ""), false);
    assert.equal(await claimAgentTrafficReport(hostId, "R1", "p1"), true); assert.equal(await claimAgentTrafficReport(hostId, "R2", "p1"), true);
    assert.equal(await claimAgentTrafficReport(hostId, "R1", "p1"), false); assert.equal(await claimAgentTrafficReport(hostId, "R1", "p2"), false);
    for (const s of [{ bytesIn: 1000, bytesOut: 2000, agentBootId: "boot-A" }, { bytesIn: 1500, bytesOut: 2600, agentBootId: "boot-A" }, { bytesIn: 900, bytesOut: 1200, agentBootId: "boot-A" }]) await recordHostTrafficSamplesBatch([{ hostId, ...s }]);
    let ht = await getHostTraffic(hostId); assert.equal(ht.bytesIn, 500); assert.equal(ht.bytesOut, 600);
    for (const s of [{ bytesIn: 100, bytesOut: 200, agentBootId: "boot-B" }, { bytesIn: 400, bytesOut: 700, agentBootId: "boot-B" }]) await recordHostTrafficSamplesBatch([{ hostId, ...s }]);
    ht = await getHostTraffic(hostId); assert.equal(ht.bytesIn, 800); assert.equal(ht.bytesOut, 1100);
    let execCount = 0;
    const idem = (scope: string, payload: Record<string, unknown>) => withApiIdempotency({ scope, clientRequestId: "req-1", userId: fx.adminId, payload, execute: async () => ({ id: ++execCount }) });
    assert.deepEqual(await idem("rules.create", { port: 0, target: "1.1.1.1" }), { id: 1 }); assert.deepEqual(await idem("rules.create", { target: "1.1.1.1", port: 0 }), { id: 1 }); assert.equal(execCount, 1);
    await assert.rejects(() => idem("rules.create", { port: 80, target: "1.1.1.1" }), (e: any) => e?.code === "CONFLICT");
    assert.deepEqual(await idem("hosts.create", { port: 80 }), { id: 2 });
    assert.ok(await cleanExpiredApiIdempotencyKeys(Math.floor(Date.now() / 1000) + 200_000) >= 2);
    assert.deepEqual(await idem("rules.create", { port: 80 }), { id: 3 });
    const sid = "sid-inv20-test";
    await createAuthSession({ userId: fx.adminId, sid, kind: "browser", expiresAt: new Date(Date.now() + 60_000) });
    assert.ok(await getActiveAuthSession(fx.adminId, sid, "browser"));
    await revokeUserAuthSessions(fx.adminId, { reason: "test-revoke" }); assert.equal(await getActiveAuthSession(fx.adminId, sid, "browser"), undefined);
    const captchaSvc = new AuthCaptchaService(), ch = captchaSvc.createLocalChallenge("slider", "198.51.100.2", "login");
    assert.equal(captchaSvc.verifyLocalChallenge("slider", { captchaId: ch.captchaId, captchaType: "slider", sliderValue: 9999 }, "198.51.100.2", "login"), false);
    assert.equal(captchaSvc.verifyLocalChallenge("slider", { captchaId: ch.captchaId, captchaType: "slider", sliderValue: 50 }, "198.51.100.2", "login"), false);
    captchaSvc.clear();
  } finally { await fx.cleanup(); }
});
