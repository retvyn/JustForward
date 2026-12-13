import assert from "node:assert/strict";
import test from "node:test";
import { applyTrafficMultiplier } from "../../shared/trafficMultiplier";
import { arb, assertProperty, runCommands, type Command } from "../../shared/propCheck";
import { AgentStatusOrderGuard, agentStatusOrderingKey } from "../agentStatusOrdering";
import { nextHostConfigRevision } from "../agentHeartbeatRoute";
import {
  clearHostPortReservationsForTest,
  tryReserveHostPort,
  type HostPortReservation,
} from "../portReservations";
import { clearRuleQuotaReservationsForTest, reserveRuleCreateQuota } from "../ruleQuotaReservations";
import { consumeAgentAuthChallenge, issueAgentAuthChallenge, resetAgentAuthChallengesForTests } from "../agentAuthChallenge";
import {
  clearPanelUrlRollout,
  evaluateAgentHeartbeatPanelUrl,
  getPanelUrlRolloutStatus,
  recordPanelUrlStatus,
  startPanelUrlRollout,
} from "../agentPanelUrlRollout";

test("code-coupled formal invariants: INV-02 traffic multiplier exactness & monotonicity on real implementation", () => {
  for (const [b, m] of [
    [0, 1],
    [1, 5000],
    [3603600422150, 4999],
    [29473379084437, 1531],
    [7205759403792793, 100],
  ]) {
    const exact = Number((BigInt(b) * BigInt(m) + 50n) / 100n);
    assert.equal(applyTrafficMultiplier(b, m), exact);
  }
  assertProperty(
    "INV-02 real applyTrafficMultiplier monotonicity & 1x identity",
    arb.tuple(arb.int(0, 1_000_000_000), arb.int(0, 1_000_000), arb.int(1, 5000)),
    ([base, delta, mul]) => {
      assert.equal(applyTrafficMultiplier(base, 100), base);
      assert.ok(applyTrafficMultiplier(base + delta, mul) >= applyTrafficMultiplier(base, mul));
    },
    { runs: 200 },
  );
});

test("code-coupled formal invariants: INV-03 stateful port reservation & concurrent quota exclusion", async () => {
  // Stateful model check (shared/propCheck.ts runCommands) driving real tryReserveHostPort/release
  type Model = { held: Map<string, HostPortReservation[]> };
  const hosts = [1, 2];
  const ports = [8080, 8081, 8082];
  const protos = ["tcp", "udp", "both"] as const;

  const reserveCmd = arb.map(
    arb.tuple(arb.oneOf(...hosts), arb.oneOf(...ports), arb.oneOf(...protos)),
    ([hostId, port, proto]): Command<Model, null> => ({
      name: `reserve(${hostId},${port},${proto})`,
      run(model) {
        const key = `${hostId}:${port}`;
        const existing = model.held.get(key) || [];
        const res = tryReserveHostPort(hostId, port, proto);
        if (existing.length > 0) {
          assert.equal(res, null, `INV-03 violated: double reservation on ${key}`);
        } else {
          assert.ok(res !== null, `expected reservation to succeed on free ${key}`);
          model.held.set(key, [res]);
        }
      },
    }),
  );

  const releaseCmd = arb.map(
    arb.tuple(arb.oneOf(...hosts), arb.oneOf(...ports)),
    ([hostId, port]): Command<Model, null> => ({
      name: `release(${hostId},${port})`,
      run(model) {
        const key = `${hostId}:${port}`;
        const existing = model.held.get(key);
        if (!existing || existing.length === 0) return;
        const r = existing.pop()!;
        r.release();
        r.release(); // idempotent double-release must not corrupt or underflow
        model.held.delete(key);
      },
    }),
  );

  try {
    assertProperty(
      "INV-03 stateful host port reservation model",
      arb.commands([reserveCmd, releaseCmd], 4, 24),
      (cmds) => {
        clearHostPortReservationsForTest();
        runCommands(() => ({ model: { held: new Map() }, real: null }), cmds);
      },
      { runs: 120 },
    );
  } finally {
    clearHostPortReservationsForTest();
  }

  // Concurrent quota reservation upper-bound (INV-03 Part B)
  clearRuleQuotaReservationsForTest();
  try {
    let dbCount = 1;
    const maxRules = 3;
    const attempts = await Promise.allSettled(
      Array.from({ length: 6 }, () =>
        reserveRuleCreateQuota({
          userId: 77,
          maxRules,
          maxPorts: maxRules,
          getRuleCount: async () => dbCount,
          getPortCount: async () => dbCount,
        }),
      ),
    );
    const granted = attempts.filter((a): a is PromiseFulfilledResult<{ release: () => Promise<void> }> => a.status === "fulfilled");
    assert.equal(granted.length, maxRules - dbCount, "INV-03 violated: concurrent admission exceeded maxRules - dbCount");
    for (const g of granted) {
      await g.value.release();
      await g.value.release(); // idempotent release
    }
    dbCount = 0;
    const afterRelease = await reserveRuleCreateQuota({
      userId: 77,
      maxRules,
      maxPorts: maxRules,
      getRuleCount: async () => dbCount,
      getPortCount: async () => dbCount,
    });
    await afterRelease.release();
  } finally {
    clearRuleQuotaReservationsForTest();
  }
});

test("code-coupled formal invariants: INV-04 stateful status monotonicity & revision non-regression", () => {
  type Model = { watermark: number; now: number };
  const baseNow = 1_750_000_000_000;
  const key = agentStatusOrderingKey(11, { ruleId: 202 });

  const emitCmd = arb.map(
    arb.int(-10_000, 10_000),
    (offset): Command<Model, AgentStatusOrderGuard> => ({
      name: `status(${offset})`,
      run(model, guard) {
        const ts = baseNow + offset;
        const accepted = guard.accept(key, ts, model.now);
        if (ts < model.watermark) {
          assert.equal(accepted, false, `INV-04 violated: accepted stale issuedAt=${ts} < watermark=${model.watermark}`);
        } else {
          assert.equal(accepted, true, `INV-04 violated: rejected monotonic issuedAt=${ts} >= watermark=${model.watermark}`);
          model.watermark = ts;
        }
      },
    }),
  );

  assertProperty(
    "INV-04 stateful AgentStatusOrderGuard monotonicity",
    arb.commands([emitCmd], 3, 25),
    (cmds) => {
      runCommands(
        () => ({ model: { watermark: 0, now: baseNow + 20_000 }, real: new AgentStatusOrderGuard() }),
        cmds,
      );
    },
    { runs: 150 },
  );

  // nextHostConfigRevision never regresses across panel restarts
  let hostCounter = 80000;
  assertProperty(
    "INV-04 nextHostConfigRevision non-regression",
    arb.tuple(arb.int(0, 10_000), arb.int(0, 10_000), arb.bool()),
    ([floor, reported, sameHash]) => {
      const hostId = hostCounter++;
      const hash = "sig-a";
      const next = nextHostConfigRevision(hostId, hash, {
        floorRevision: floor,
        reportedReceivedRevision: reported,
        reportedReceivedHash: sameHash ? hash : "sig-old",
        reportedAppliedHash: sameHash ? hash : "sig-old",
      });
      const maxBase = Math.max(floor, reported, 1);
      assert.ok(next >= maxBase, `revision regressed: ${next} < ${maxBase}`);
      if (!sameHash && Math.max(floor, reported) > 0) {
        assert.ok(next > Math.max(floor, reported), `changed hash must strictly increment revision: ${next} <= ${Math.max(floor, reported)}`);
      }
    },
    { runs: 200 },
  );
});

test("code-coupled formal invariants: INV-06 V2 challenge replay impossibility under -1000ms future skew", () => {
  resetAgentAuthChallengesForTests();
  try {
    const issuedAt = 1_750_000_010_000;
    const ch = issueAgentAuthChallenge(issuedAt);
    // Consuming 500ms before issuedAt (within -1000ms tolerance) must still block replay at +599.5s (CEX-2 fix)
    assert.equal(consumeAgentAuthChallenge(ch, issuedAt - 500), true);
    assert.equal(consumeAgentAuthChallenge(ch, issuedAt + 599_500), false);
    assert.equal(consumeAgentAuthChallenge(ch, issuedAt + 600_000), false);
  } finally {
    resetAgentAuthChallengesForTests();
  }
});

test("code-coupled formal invariants: INV-09 panel URL rollout preserves verified URL on failure", async () => {
  const hostId = 9009;
  clearPanelUrlRollout();
  try {
    const now = 1_750_000_000_000;
    const hostObj = { id: hostId, name: "edge-1", isOnline: true };
    const rollout = await startPanelUrlRollout({
      targetPanelUrl: "https://new-panel.example.com",
      previousPanelUrl: "https://old-panel.example.com",
      hosts: [hostObj],
      now: () => now,
      pushPanelUrl: () => true,
      pushRefresh: () => true,
      log: () => {},
    });
    const inst = evaluateAgentHeartbeatPanelUrl({
      host: hostObj,
      reportedPanelUrl: "https://old-panel.example.com",
      configuredPanelUrl: "https://new-panel.example.com",
      now,
    });
    assert.equal(inst?.rolloutId, rollout.rolloutId);
    assert.equal(inst?.targetPanelUrl, "https://new-panel.example.com");

    recordPanelUrlStatus({
      host: hostObj,
      rolloutId: rollout.rolloutId || undefined,
      status: "failed",
      currentPanelUrl: "https://old-panel.example.com",
      targetPanelUrl: "https://new-panel.example.com",
      error: "dial tcp timeout",
      now: now + 1000,
      log: () => {},
    });
    const st = getPanelUrlRolloutStatus();
    const hostState = st.hosts.find((h) => h.hostId === hostId);
    assert.equal(hostState?.status, "failed");
    assert.equal(hostState?.currentPanelUrl, "https://old-panel.example.com");
    // Failure backoff must suppress immediate re-dispatch on the next heartbeat
    const suppressed = evaluateAgentHeartbeatPanelUrl({
      host: hostObj,
      reportedPanelUrl: "https://old-panel.example.com",
      configuredPanelUrl: "https://new-panel.example.com",
      now: now + 2000,
    });
    assert.equal(suppressed, null);
  } finally {
    clearPanelUrlRollout();
  }
});
