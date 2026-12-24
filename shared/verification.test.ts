import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import {
  arb, assertProperty, commands, createRng, runCommands, type Command,
} from "./propCheck";
import {
  applyTrafficMultiplier, formatTrafficMultiplier, normalizeTrafficMultiplier,
  TRAFFIC_MULTIPLIER_MAX, TRAFFIC_MULTIPLIER_MIN, trafficMultiplierFromInput, trafficMultiplierToInputValue,
} from "./trafficMultiplier";
import { formatVersionLabel, isReleaseSemver } from "./versions";
import {
  buildLinkAvailabilityIndex, LINK_PROBE_FRESH_MS, resolveFreshLinkProbe, resolveLinkAvailability,
} from "./linkAvailability";
import {
  isRuleLatencyReportMethodCompatible, linkProbeMethodForProtocol, normalizeLinkProbeMethod,
  normalizeRuleLatencyProbeMethod, ruleLatencyProbeMethodForProtocol,
} from "./latencyProbe";
import {
  combineAgentProbeCounts, hasAgentProbeCounter, isAgentTcpingResult, isSelfTestMeta, normalizeAgentProbeCounts,
} from "./agentDtos";
import { getNetworkTestHeadlineLatencyMs, networkTestSummary } from "./networkTestSummary";
import { forwardGroupRouteMembers, forwardGroupSelfTestSource } from "./forwardGroup";
import { forwardGroupDdnsHostValue, normalizeForwardGroupRecordType, splitForwardGroupDdnsValues } from "./forwardGroupDdns";
import {
  DEFAULT_FORWARD_PROTOCOL_SETTINGS, FORWARD_TYPES, FORWARD_TYPE_LABELS, JUSTFORWARD_TCP_MODES,
  JUSTFORWARD_TUNNEL_PROTOCOLS, TUNNEL_ENGINES, TUNNEL_PROTOCOLS, formatForwardRuleProtocol,
  formatTunnelProtocolShort, forwardRuleProtocols, getTunnelEngineByMode, isForwardProtocolEnabled,
  isForwardRuleProtocolTcpEnabled, isForwardRuleProtocolUdpEnabled, isJustForwardTunnelProtocol,
  justForwardTunnelTcpMode, normalizeForwardProtocolSettings, normalizeForwardRuleProtocol,
  normalizeJustForwardTcpMode,
} from "./forwardTypes";
import {
  AGENT_INSTALLER_RAW_URL, applyGithubAccelerator, buildAgentInstallerCommand, buildDockerComposePanelCommand,
  dockerImageCandidatesForVersion, effectiveGithubAccelerator, GHCR_DOCKER_IMAGE, githubDownloadCandidates,
  isGithubDownloadUrl, normalizeGithubAcceleratorUrl, panelUpdateGithubAccelerator, shellSingleQuote,
} from "./githubAccelerator";
import { chinaProvince, operationsDate, operationsDay, operationsRange } from "./operations";
import { billingAddMonthsClamped, billingCalendarParts, billingDateTime, billingDaysInMonth } from "./billingTime";
import { pageResult, pageWindowForTotal } from "./pagination";
import {
  BUILTIN_AVATARS, builtinAvatarForSeed, builtinAvatarPath, builtinAvatarValue, isBuiltinAvatarValue,
  isIdenticonAvatarValue, isValidAvatarValue, isValidBrandLogoValue, migrateLegacyAvatarValue,
  normalizeAvatarValue, randomBuiltinAvatarValue, renderIdenticonSvg,
} from "./avatar";
import {
  HOST_NETWORK_SAMPLE_MAX_AGE_MS, hostNetworkSampleAgeMs, hostNetworkSpeed, stampHostNetworkMetrics,
} from "./hostNetworkSpeed";
import { hostTrafficExcluded, hostTrafficUsageBytes, normalizeHostTrafficFailoverPercent, normalizeHostTrafficMeasureMode, normalizeHostTrafficResetDay, shouldExcludeHostForTraffic } from "./hostTrafficPolicy";
import { MAX_HOST_ADDRESSES, normalizeHostIp, withHostPrimary } from "./hostAddresses";
import { hostAgentPanelUrlOverride, normalizeAgentPanelUrl } from "./agentPanelUrl";
import { assertRuleWritable, ruleLimitReason, ruleTrafficUsed } from "./ruleLimits";
import {
  defaultRuleTableLayout, normalizeRuleTableLayout, RULE_TABLE_COLUMNS, ruleTableColumns, ruleTableLayoutSchema,
} from "./ruleTableLayout";
import {
  defaultHostTableLayout, HOST_TABLE_COLUMNS, hostTableColumns, hostTableLayoutSchema, normalizeHostTableLayout,
} from "./hostTableLayout";
import { normalizeHostCountryOverride } from "./hostCountry";
import { countryLabelPoints } from "./countryLabelPoints";

test("propCheck engine: deterministic PRNG, integer/array/stateful command shrinking & seed reporting", () => {
  const r1 = createRng(2026), r2 = createRng(2026);
  for (let i = 0; i < 64; i++) assert.equal(r1.nextU32(), r2.nextU32());
  assertProperty("combinators-well-typed", arb.record({
    i: arb.int(-10, 10), n: arb.nat(20), u: arb.safeUint(), b: arb.bool(),
    s: arb.string(0, 8), a: arb.ascii(0, 8), h: arb.hex(1, 8), p: arb.port(),
    v4: arb.ip4(), v6: arb.ip6(), c: arb.cidr(),
  }), (x) => x.i >= -10 && x.i <= 10 && x.n >= 0 && Number.isSafeInteger(x.u) && x.u >= 0
    && /^[\x20-\x7e]*$/.test(x.a) && /^[0-9a-f]+$/.test(x.h) && x.p >= 1 && x.p <= 65535
    && /^(\d{1,3}\.){3}\d{1,3}$/.test(x.v4) && x.v6.includes(":") && x.c.includes("/"));

  assert.throws(
    () => assertProperty("min-int", arb.int(0, 5000), (n) => n < 37, { runs: 250, seed: 77 }),
    /seed=77.*Counterexample: 37/s,
  );
  type State = { count: number };
  const cmdArbs = [
    arb.constant<Command<State, State>>({ name: "inc", run(m, r) { m.count++; r.count++; assert.ok(r.count < 3); } }),
    arb.constant<Command<State, State>>({ name: "noop", run() {} }),
  ];
  assert.throws(
    () => assertProperty("min-cmds", commands(cmdArbs, 1, 15), (cs) => runCommands(() => ({ model: { count: 0 }, real: { count: 0 } }), cs), { runs: 250, seed: 99 }),
    /Counterexample: \[\{"name":"inc"\},\{"name":"inc"\},\{"name":"inc"\}\]/,
  );
});

test("trafficMultiplier: exact BigInt parity, monotonicity, 1x identity & IEEE-754 TB-scale regression fix", () => {
  // Real historical/Z3-discovered IEEE-754 53-bit overflow counterexamples:
  for (const [bytes, mult, expected] of [
    [3_603_600_422_150, 4999, 180_143_985_103_279],
    [11_766_426_198_350, 1531, 180_143_985_096_739],
    [29_473_379_084_437, 1531, 451_237_433_782_730],
    [178_360_381_282_050, 101, 180_143_985_094_871],
    [7_205_759_403_792_793, 100, 7_205_759_403_792_793],
  ]) assert.equal(applyTrafficMultiplier(bytes, mult), expected);

  for (const bad of [NaN, Infinity, -Infinity, -100, 0]) assert.equal(applyTrafficMultiplier(bad, 250), 0);
  assert.equal(formatTrafficMultiplier(100), "1x");
  assert.equal(formatTrafficMultiplier(150), "1.5x");
  assert.equal(formatTrafficMultiplier(125), "1.25x");

  assertProperty("multiplier-clamping-roundtrip", arb.int(-10_000, 20_000), (raw) => {
    const n = normalizeTrafficMultiplier(raw);
    return n >= TRAFFIC_MULTIPLIER_MIN && n <= TRAFFIC_MULTIPLIER_MAX
      && trafficMultiplierFromInput(trafficMultiplierToInputValue(n)) === n;
  });

  assertProperty("applyTrafficMultiplier-exact-and-monotonic", arb.tuple(arb.safeUint(), arb.safeUint(), arb.int(1, 5000), arb.int(1, 5000)), ([b1, b2, m1, m2]) => {
    const loB = Math.min(b1, b2), hiB = Math.max(b1, b2);
    const loM = Math.min(m1, m2), hiM = Math.max(m1, m2);
    const exact = (BigInt(loB) * BigInt(loM) + 50n) / 100n;
    const actual = applyTrafficMultiplier(loB, loM);
    if (exact <= BigInt(Number.MAX_SAFE_INTEGER)) assert.equal(BigInt(actual), exact);
    else assert.equal(actual, Number(exact));
    assert.equal(applyTrafficMultiplier(loB, 100), loB);
    assert.ok(applyTrafficMultiplier(loB, loM) <= applyTrafficMultiplier(hiB, loM));
    assert.ok(applyTrafficMultiplier(loB, loM) <= applyTrafficMultiplier(loB, hiM));
  }, { runs: 500, seed: 101 });
});

test("versions: semver classification, label formatting & runtime env precedence", () => {
  assertProperty("semver-valid-and-label-idempotent", arb.tuple(arb.nat(99), arb.nat(99), arb.nat(99), arb.oneOf("", "-rc.1", "-beta.2")), ([maj, min, pat, pre]) => {
    const raw = `${maj}.${min}.${pat}${pre}`;
    const expected = raw !== "0.0.0-dev";
    assert.equal(isReleaseSemver(raw), expected);
    assert.equal(isReleaseSemver(`v${raw}`), expected);
    assert.equal(formatVersionLabel(raw), `v${raw}`);
    assert.equal(formatVersionLabel(`V${raw}`), `v${raw}`);
  });
  for (const bad of ["", null, undefined, "dev", "vdev", "0.0.0-dev", "1.2", "1.2.3..4", "1.2.3_rc", "main"]) {
    assert.equal(isReleaseSemver(bad), false);
  }
  assert.equal(formatVersionLabel("vdev"), "dev");
  assert.equal(formatVersionLabel("   "), "");

  const probeEnv = (extra: Record<string, string>) => {
    const env = Object.fromEntries(Object.entries(process.env).filter(([k, v]) => v !== undefined && !k.startsWith("JUSTFORWARD_")));
    Object.assign(env, extra);
    const r = spawnSync(process.execPath, ["--import", "tsx", "-e", 'import * as v from "./shared/versions.ts"; console.log(JSON.stringify({ a: v.APP_VERSION, g: v.AGENT_VERSION, c: v.PANEL_AGENT_COMPATIBILITY }));'], { cwd: process.cwd(), env, encoding: "utf8", timeout: 15_000 });
    assert.equal(r.status, 0, r.stderr);
    return JSON.parse(r.stdout.trim());
  };
  assert.deepEqual(probeEnv({}), { a: "dev", g: "dev", c: [] });
  assert.deepEqual(probeEnv({ JUSTFORWARD_IMAGE_VERSION: "v0.2.0" }), { a: "0.2.0", g: "0.2.0", c: [{ panelVersion: "0.2.0", agentVersion: "0.2.0" }] });
  assert.deepEqual(probeEnv({ JUSTFORWARD_APP_VERSION: "v1.2.3", JUSTFORWARD_VERSION: "0.3.0", JUSTFORWARD_AGENT_VERSION: "dev" }), { a: "1.2.3", g: "dev", c: [] });
});

test("linkAvailability: probe freshness/skew precedence, ICMP-blocked online availability & multi-hop topology index", () => {
  const now = 1_800_000_000_000;
  assertProperty("fresh-probe-window", arb.tuple(arb.int(-120_000, LINK_PROBE_FRESH_MS + 120_000), arb.nat(2000), arb.bool()), ([ageMs, lat, timeout]) => {
    const res = resolveFreshLinkProbe({ latestLatencyAt: now - ageMs, latestLatencyMs: lat, latestLatencyIsTimeout: timeout }, now);
    const fresh = ageMs >= -60_000 && ageMs <= LINK_PROBE_FRESH_MS;
    assert.equal(res, !fresh ? null : timeout ? "unavailable" : "available");
  });

  // Disabled & invalid config beat fresh probe; fresh TCP/connect probe beats offline hostsLoaded fallback
  assert.equal(resolveLinkAvailability({ label: "隧道", enabled: false, probe: { latestLatencyAt: now, latestLatencyMs: 5 }, hostsLoaded: true }, now).status, "disabled");
  assert.equal(resolveLinkAvailability({ label: "隧道", enabled: true, configurationValid: false, probe: { latestLatencyAt: now, latestLatencyMs: 5 }, hostsLoaded: true }, now).status, "unavailable");
  const probeAvail = resolveLinkAvailability({ label: "隧道", enabled: true, probe: { latestLatencyAt: now - 5_000, latestLatencyMs: 12 }, hostsLoaded: true, requiredNodes: [{ id: 1, available: false }] }, now);
  assert.equal(probeAvail.status, "available");
  assert.equal(probeAvail.source, "probe");
  assert.equal(resolveLinkAvailability({ label: "隧道", enabled: true, hostsLoaded: false }, now).status, "pending");

  const idx = buildLinkAvailabilityIndex({
    now,
    hosts: [{ id: 1, isOnline: true, ip: "1.1.1.1" }, { id: 2, isOnline: false, ip: "2.2.2.2" }, { id: 3, isOnline: true, ip: "3.3.3.3" }, { id: 4, isOnline: true, ip: "4.4.4.4" }],
    tunnels: [
      { id: 10, isEnabled: true, hopHostIds: [1, 2, 3, 4], relayMode: "failover", entryHostId: 1, exitHostId: 4 },
      { id: 11, isEnabled: true, entryHostId: 1, exitHostId: 2 },
    ],
    groups: [
      { id: 20, groupMode: "chain", isEnabled: true, members: [{ id: 1, tunnelId: 10, isEnabled: true }, { id: 2, hostId: 3, isEnabled: true }] },
      { id: 21, groupMode: "entry", isEnabled: true, domain: "in.example.com", recordType: "A", chinaHealthCheckEnabled: true, members: [{ id: 5, hostId: 1, isEnabled: true, chinaHealthStatus: "healthy" }, { id: 6, hostId: 2, isEnabled: true, chinaHealthStatus: "unhealthy" }] },
      { id: 22, groupMode: "port", isEnabled: true, members: [{ id: 7, hostId: 1, isEnabled: true }] },
      { id: 23, groupMode: "port", isEnabled: true, members: [{ id: 8, hostId: 1, isEnabled: true }, { id: 9, hostId: 3, isEnabled: true }] },
      { id: 24, groupMode: "port", isEnabled: true, members: [{ id: 10, hostId: 1, isEnabled: true }, { id: 11, hostId: 2, isEnabled: true }] },
      { id: 25, groupMode: "port", isEnabled: true, members: [{ id: 12, hostId: 2, isEnabled: true }] },
    ],
  });
  assert.equal(idx.tunnelAvailabilityById.get(10)?.status, "degraded");
  assert.equal(idx.tunnelAvailabilityById.get(10)?.available, true);
  assert.equal(idx.tunnelAvailabilityById.get(11)?.status, "unavailable");
  assert.equal(idx.groupAvailabilityById.get(20)?.status, "available");
  assert.equal(idx.groupAvailabilityById.get(21)?.status, "available");
  assert.deepEqual([...(idx.groupAvailabilityById.get(21)?.usableMemberIds || [])], [5]);
  assert.equal(idx.groupAvailabilityById.get(22)?.status, "available");
  // Multi-host port-forward groups must be available when all hosts online, degraded when partial online, unavailable when offline
  assert.equal(idx.groupAvailabilityById.get(23)?.status, "available");
  assert.equal(idx.groupAvailabilityById.get(23)?.available, true);
  assert.deepEqual([...(idx.groupAvailabilityById.get(23)?.usableMemberIds || [])], [8, 9]);
  assert.equal(idx.groupAvailabilityById.get(24)?.status, "degraded");
  assert.equal(idx.groupAvailabilityById.get(24)?.available, true);
  assert.deepEqual([...(idx.groupAvailabilityById.get(24)?.usableMemberIds || [])], [10]);
  assert.equal(idx.groupAvailabilityById.get(25)?.status, "unavailable");
});

test("latencyProbe, agentDtos & networkTestSummary: UDP connect-probe policy, ratio math & output parsing", () => {
  assertProperty("udp-never-uses-icmp-or-tcping", arb.oneOf("tcp", "udp", "both", "TCP+UDP", "UDP/TCP", "invalid", ""), (proto) => {
    const norm = normalizeForwardRuleProtocol(proto);
    assert.equal(linkProbeMethodForProtocol(proto), norm === "udp" ? "connect" : "tcp");
    assert.equal(ruleLatencyProbeMethodForProtocol(proto), norm === "udp" ? "connect" : "tcping");
    if (norm === "udp") {
      assert.equal(isRuleLatencyReportMethodCompatible(proto, "tcping"), false);
      assert.equal(isRuleLatencyReportMethodCompatible(proto, "tcp"), false);
      assert.equal(isRuleLatencyReportMethodCompatible(proto, "connect"), true);
    } else {
      assert.equal(isRuleLatencyReportMethodCompatible(proto, "tcping"), true);
    }
  });
  assert.equal(normalizeLinkProbeMethod("udp"), "connect");
  assert.equal(normalizeRuleLatencyProbeMethod("tcp"), "tcping");

  // Exact probe ratio combination without float truncation (29/100 bug)
  assert.deepEqual(combineAgentProbeCounts([
    { probeCount: 100, probeSuccesses: 29, isTimeout: false },
    { probeCount: 100, probeSuccesses: 100, isTimeout: false },
  ]), { probeCount: 100, probeSuccesses: 29 });

  assertProperty("probe-counts-bounded", arb.tuple(arb.int(1, 1024), arb.int(0, 1024), arb.bool()), ([c, s, to]) => {
    const n = normalizeAgentProbeCounts({ probeCount: c, probeSuccesses: s, isTimeout: to }, { legacyZeroAsSuccess: false });
    return n.probeCount >= 1 && n.probeCount <= 1024 && n.probeSuccesses >= 0 && n.probeSuccesses <= n.probeCount;
  });
  assert.equal(hasAgentProbeCounter({ probeCounterEpoch: "e1", probeTotalCount: 10, probeTotalSuccesses: 11 }), false);
  assert.equal(isAgentTcpingResult({ ruleId: 1, probeCount: 4, probeSuccesses: 3, probeCounterEpoch: "ep1", probeTotalCount: 10, probeTotalSuccesses: 9 }), true);
  assert.equal(isAgentTcpingResult({ ruleId: 1, probeCount: 4, probeSuccesses: 2, probeCounterEpoch: "ep1", probeTotalCount: 10, probeTotalSuccesses: 9 }), false);
  assert.equal(isSelfTestMeta({ kind: "tunnel-hop-summary", tunnelId: 1 }), false);
  assert.equal(isSelfTestMeta({ kind: "forward-chain", groupId: 3 }), true);

  assert.equal(getNetworkTestHeadlineLatencyMs("ping", "4 packets transmitted, 4 received, 0% packet loss\nrtt min/avg/max/mdev = 2.8/3.02/3.2/0.1 ms"), 3.02);
  assert.equal(getNetworkTestHeadlineLatencyMs("tcp", "TCP 1.1.1.1:443 连接成功\n连接延迟：7.2ms"), 7.2);
  assert.equal(getNetworkTestHeadlineLatencyMs("tcp", "TCP 1.1.1.1:443 连接失败或超时\n耗时: 10002 ms"), null);
  assert.equal(getNetworkTestHeadlineLatencyMs("mtr", "  1.|-- ??? 100.0% 10 0.0 0.0\n  2.|-- 1.1.1.1 0.0% 10 2.8 3.4"), 3.4);
  assert.equal(getNetworkTestHeadlineLatencyMs("traceroute6", " 1 2001:db8::1 2.0 ms\n 2 * * *"), null);
  assert.ok(networkTestSummary("traceroute", Array.from({ length: 80 }, (_, i) => ` ${i + 1} 10.0.0.1 1.0 ms`).join("\n")).hops.length <= 64);
});

test("forwardGroup & forwardTypes: chain order immutability, failover active priority, DDNS & protocol normalization", () => {
  const memberArb = arb.record({ id: arb.int(1, 50), priority: arb.int(0, 10), isEnabled: arb.oneOf<boolean | number | string>(true, false, 0, 1, "0", "false"), online: arb.bool() });
  assertProperty("group-route-order-invariants", arb.tuple(arb.array(memberArb, 0, 12), arb.int(0, 50), arb.oneOf("failover", "chain")), ([raw, activeId, groupMode]) => {
    const members = raw.map((m, i) => ({ id: m.id * 100 + i + 1, priority: m.priority, isEnabled: m.isEnabled, host: { isOnline: m.online } }));
    const snap = members.map((m) => m.id);
    const ordered = forwardGroupRouteMembers({ groupMode, activeMemberId: activeId, members });
    assert.deepEqual(members.map((m) => m.id), snap, "must not mutate input");
    for (const m of ordered) assert.ok(![false, 0, "0", "false"].includes(m.isEnabled));
    if (groupMode === "chain") {
      for (let i = 1; i < ordered.length; i++) {
        assert.ok(ordered[i - 1].priority < ordered[i].priority || (ordered[i - 1].priority === ordered[i].priority && ordered[i - 1].id < ordered[i].id));
      }
    } else if (ordered.some((m) => m.id === activeId)) {
      assert.equal(ordered[0].id, activeId);
    }
  });
  assert.equal(forwardGroupSelfTestSource({ batchId: "pe-1", hostId: 1, requestMessage: JSON.stringify({ kind: "forward-group" }) }), null);
  assert.deepEqual(forwardGroupSelfTestSource({ hostId: 2, requestMessage: JSON.stringify({ kind: "forward-group", sourceLabel: "备", targetLabel: "规" }) }), { hostId: 2, label: "备", targetLabel: "规" });
  assert.equal(normalizeForwardGroupRecordType("aaaa"), "AAAA");
  assert.deepEqual(splitForwardGroupDdnsValues("1.1.1.1, 2001:db8::1, 1.1.1.1"), ["1.1.1.1", "2001:db8::1"]);
  assert.equal(forwardGroupDdnsHostValue({ ip: "1.1.1.1", ipv6: "2001:db8::1" }, "BOTH"), "1.1.1.1,2001:db8::1");

  assert.deepEqual([...FORWARD_TYPES], ["iptables", "nftables", "realm", "socat", "gost", "justforward"]);
  assert.equal(FORWARD_TYPE_LABELS.justforward, "JustForward");
  assert.deepEqual([...JUSTFORWARD_TCP_MODES], ["sockmap", "tc_l4"]);
  assert.equal(normalizeJustForwardTcpMode("tc_l4"), "tc_l4");
  assert.equal(normalizeJustForwardTcpMode("TC_L4"), "tc_l4");
  assert.equal(normalizeJustForwardTcpMode("sockmap"), "sockmap");
  assert.equal(normalizeJustForwardTcpMode("unknown"), "sockmap");
  assert.deepEqual([...TUNNEL_ENGINES], ["gost", "realm", "justforward"]);
  assert.deepEqual([...JUSTFORWARD_TUNNEL_PROTOCOLS], ["jf_tc_l4"]);
  assert.equal(TUNNEL_PROTOCOLS.length, 11);
  assert.equal(getTunnelEngineByMode("realm_wss"), "realm");
  assert.equal(getTunnelEngineByMode("jf_sockmap"), "justforward");
  assert.equal(getTunnelEngineByMode("jf_tc_l4"), "justforward");
  assert.equal(getTunnelEngineByMode("mtls"), "gost");
  assert.equal(isJustForwardTunnelProtocol("jf_tc_l4"), true);
  assert.equal(isJustForwardTunnelProtocol("jf_sockmap"), true);
  assert.equal(justForwardTunnelTcpMode("jf_tc_l4"), "tc_l4");
  assert.equal(justForwardTunnelTcpMode("jf_sockmap"), "sockmap");
  assert.equal(formatTunnelProtocolShort("realm_ws"), "WS");
  assert.equal(formatTunnelProtocolShort("jf_sockmap"), "JustForward");
  assert.equal(formatTunnelProtocolShort("jf_tc_l4"), "JustForward");
  assert.equal(formatForwardRuleProtocol("TCP+UDP"), "TCP + UDP");
  assertProperty("l4-protocol-consistency", arb.oneOf("tcp", "udp", "both", "TCP+UDP", "udp_tcp", "TCP/UDP", "bad", ""), (p) => {
    const list = forwardRuleProtocols(p);
    return list.includes("tcp") === isForwardRuleProtocolTcpEnabled(p) && list.includes("udp") === isForwardRuleProtocolUdpEnabled(p);
  });
  const normSettings = normalizeForwardProtocolSettings({ iptables: false, tls: "false", nginx: true, justforward: true });
  assert.equal("nginx" in normSettings, false);
  assert.equal(isForwardProtocolEnabled(normSettings, "tls"), false);
  assert.equal(isForwardProtocolEnabled(DEFAULT_FORWARD_PROTOCOL_SETTINGS, "mtcp"), true);
});

test("githubAccelerator: URL normalization, fallback candidates, Docker candidates & shell-injection safety", () => {
  assert.equal(normalizeGithubAcceleratorUrl("https://mirror.example.com///"), "https://mirror.example.com");
  assert.equal(normalizeGithubAcceleratorUrl("https://mirror.example.com/prefix/"), "https://mirror.example.com/prefix");
  for (const bad of [
    "",
    "ftp://mirror.example.com",
    "javascript:alert(1)",
    "https://mirror.example.com?a=1",
    "https://mirror.example.com#frag",
    "https://u:p@mirror.example.com",
    "https://mirror.example.com/a b",
    "https://mirror.example.com/https://github.com/retvyn/JustForward",
    "https://mirror.example.com/http://github.com",
  ]) {
    assert.equal(normalizeGithubAcceleratorUrl(bad), "", `must reject accelerator: ${bad}`);
  }
  assert.equal(isGithubDownloadUrl(AGENT_INSTALLER_RAW_URL), true);
  assert.equal(isGithubDownloadUrl("https://api.github.com/repos/retvyn/JustForward/releases/latest"), true);
  assert.equal(isGithubDownloadUrl("https://example.com/file.bin"), false);

  const accel = effectiveGithubAccelerator({ enabled: true, url: "https://mirror.example.com/" });
  assert.deepEqual(accel, { enabled: true, url: "https://mirror.example.com" });
  assert.deepEqual(panelUpdateGithubAccelerator({ enabled: true, url: "https://mirror.example.com", panelUpdateEnabled: false }), { enabled: false, url: "https://mirror.example.com" });
  assert.deepEqual(panelUpdateGithubAccelerator({ enabled: true, url: "https://mirror.example.com" }), { enabled: true, url: "https://mirror.example.com" });

  const accelScript = `https://mirror.example.com/${AGENT_INSTALLER_RAW_URL}`;
  assert.equal(applyGithubAccelerator(AGENT_INSTALLER_RAW_URL, accel), accelScript);
  assert.equal(applyGithubAccelerator(accelScript, accel), accelScript, "must not double-prefix accelerated URL");
  assert.equal(applyGithubAccelerator("https://example.com/a.sh", accel), "https://example.com/a.sh");
  assert.deepEqual(githubDownloadCandidates(AGENT_INSTALLER_RAW_URL, accel), [accelScript, AGENT_INSTALLER_RAW_URL]);
  assert.deepEqual(githubDownloadCandidates(AGENT_INSTALLER_RAW_URL, { enabled: false, url: "https://mirror.example.com" }), [AGENT_INSTALLER_RAW_URL]);

  assert.deepEqual(dockerImageCandidatesForVersion("0.1.0"), [`${GHCR_DOCKER_IMAGE}:v0.1.0`]);
  assert.deepEqual(dockerImageCandidatesForVersion("1.0.0", "registry.local:5000/jf:latest"), ["registry.local:5000/jf:v1.0.0"]);

  // Safety: untrusted version strings NEVER inject shell commands into compose upgrade command
  assertProperty("docker-compose-command-no-injection", arb.string(1, 32), (raw) => {
    const cmd = buildDockerComposePanelCommand({ targetVersion: raw });
    if (cmd === "docker compose pull && docker compose up -d") return true;
    const m = cmd.match(/:v([0-9A-Za-z._-]+)#/);
    return m !== null && !/[;&|`$<>()\n\r]/.test(m[1]);
  });
  assertProperty("shell-single-quote-safe", arb.string(0, 30), (raw) => {
    const q = shellSingleQuote(raw);
    return q.startsWith("'") && q.endsWith("'") && q.replace(/'\\''/g, "").slice(1, -1).includes("'") === false;
  });

  const directInstall = buildAgentInstallerCommand({ action: "install", panelUrl: "https://p.example.com", token: "tok'1" });
  assert.ok(directInstall.includes(AGENT_INSTALLER_RAW_URL) && directInstall.includes("'tok'\\''1'"));
  assert.doesNotMatch(directInstall, /--github-accelerator/);
  const accelInstall = buildAgentInstallerCommand({ action: "install", panelUrl: "https://p.example.com", token: "tok'1", accelerator: accel });
  assert.ok(accelInstall.includes(accelScript) && accelInstall.includes("--github-accelerator 'https://mirror.example.com'"));
  const accelUninstall = buildAgentInstallerCommand({ action: "uninstall", panelUrl: "https://p.example.com", accelerator: accel });
  assert.ok(accelUninstall.includes(accelScript) && accelUninstall.includes("--uninstall") && !accelUninstall.includes("--github-accelerator"));
  for (const cmd of [directInstall, accelInstall, accelUninstall]) {
    const shCheck = spawnSync("sh", ["-n", "-c", cmd], { encoding: "utf8" });
    assert.equal(shCheck.status, 0, `buildAgentInstallerCommand failed sh -n: ${shCheck.stderr}`);
  }

  // Root READMEs reference retvyn/JustForward on GitHub and GHCR with valid relative links
  const repoRoot = path.resolve(import.meta.dirname, "..");
  for (const readmeName of ["README.md", "README.en.md"]) {
    const readmePath = path.join(repoRoot, readmeName);
    const readme = fs.readFileSync(readmePath, "utf8");
    assert.ok(readme.includes("https://github.com/retvyn/JustForward/releases"), `${readmeName} must link to GitHub Releases`);
    assert.ok(readme.includes("image: ghcr.io/retvyn/justforward:latest"), `${readmeName} must use GHCR docker image`);
    assert.ok(readme.includes("curl -fsSL 'https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh' | sh\n"), `${readmeName} interactive command must use GitHub`);
    assert.ok(readme.includes("--github-accelerator"), `${readmeName} must document --github-accelerator`);
    for (const rel of ["./LICENSE", "./Dockerfile", "./docs/guide/index.md", "docs/guide/agent-proxy-manager.md", "docs/guide/env-vars.md", readmeName === "README.md" ? "./README.en.md" : "./README.md"]) {
      assert.ok(readme.includes(rel), `${readmeName} missing relative link ${rel}`);
      assert.ok(fs.existsSync(path.resolve(repoRoot, rel)), `${readmeName} broken relative target ${rel}`);
    }
  }
});

test("operations, billingTime & pagination: UTC+8 calendar invariants, province mapping & bounds", () => {
  const now = Date.parse("2026-10-16T17:00:00Z") / 1000;
  assert.equal(operationsDate(now), "2026-10-17");
  assert.equal(operationsDay(now), Date.parse("2026-10-16T16:00:00Z") / 1000);
  assert.equal(operationsRange("2026-09-18", "2026-10-17", now).end - operationsRange("2026-09-18", "2026-10-17", now).start, 30 * 86400);
  for (const [f, t] of [["2026-02-31", "2026-10-17"], ["2026-09-17", "2026-10-17"], ["2026-10-17", "2026-10-18"], ["2026-10-17", "2026-10-16"]]) {
    assert.throws(() => operationsRange(f, t, now));
  }
  assert.equal(chinaProvince("CN", "Shaanxi"), "陕西");
  assert.equal(chinaProvince("CN", "Shanxi"), "山西");
  assert.equal(chinaProvince("HK", ""), "香港");
  assert.equal(chinaProvince("US", "Guangdong"), null);

  assertProperty("billing-date-roundtrip", arb.tuple(arb.int(2020, 2035), arb.int(1, 12), arb.int(1, 28), arb.int(0, 23), arb.int(0, 59)), ([y, mo, d, h, mi]) => {
    const dt = billingDateTime(y, mo, d, h, mi, 0);
    const p = billingCalendarParts(dt);
    return p.year === y && p.month === mo && p.day === d && p.hour === h && p.minute === mi;
  });
  assert.equal(billingCalendarParts(billingAddMonthsClamped(billingDateTime(2026, 1, 31), 1)).day, billingDaysInMonth(2026, 2));

  assertProperty("pagination-window-bounds", arb.tuple(arb.int(-5, 50), arb.int(-5, 200), arb.int(-10, 500)), ([page, pageSize, total]) => {
    const w = pageWindowForTotal({ page, pageSize }, total);
    const r = pageResult([], total, { page, pageSize });
    return w.page >= 1 && w.page <= r.totalPages && w.pageSize >= 1 && w.pageSize <= 100 && w.offset === (w.page - 1) * w.pageSize;
  });
});

test("avatar: deterministic SVG identicons, XSS/oversize rejection & legacy migration", () => {
  assert.equal(BUILTIN_AVATARS.length, 20);
  assert.equal(new Set(BUILTIN_AVATARS.map((a) => builtinAvatarPath(builtinAvatarValue(a.id)))).size, 20);
  for (const unsafe of ["builtin:unknown", "builtin:../x", "https://evil.test/a.png", "javascript:alert(1)", "data:image/svg+xml;base64,PHN2Zz4=", "identicon:bad/seed", `data:image/png;base64,${"YQ==".repeat(20_000)}`]) {
    assert.equal(isValidAvatarValue(unsafe), false, unsafe);
    assert.equal(normalizeAvatarValue(unsafe), null);
    assert.match(builtinAvatarPath(unsafe, "u1"), /^data:image\/svg\+xml;utf8,/);
  }
  assert.equal(isValidBrandLogoValue(`data:image/png;base64,${"YQ==".repeat(40_000)}`), false);
  for (const old of ["avataaars:u", "multiavatar:u", "preset:u"]) {
    assert.equal(migrateLegacyAvatarValue(old), builtinAvatarForSeed("u"));
  }
  const uploaded = "data:image/webp;base64,YQ==";
  assert.equal(migrateLegacyAvatarValue(uploaded), uploaded);
  assertProperty("identicon-svg-valid-and-random-excludes", arb.ascii(1, 20), (seed) => {
    const svg = renderIdenticonSvg(seed);
    const cur = builtinAvatarForSeed(seed), rnd = randomBuiltinAvatarValue(cur);
    return (svg.match(/<rect /g) || []).length >= 5 && isIdenticonAvatarValue(rnd) && isBuiltinAvatarValue(rnd) && rnd !== cur;
  });
});

test("hostNetworkSpeed, hostTrafficPolicy, hostAddresses, agentPanelUrl, ruleLimits & country points", () => {
  const now = 1_800_000_000_000;
  const prev = { recordedAt: now - 3000, uptime: 100, networkIn: 1000, networkOut: 2000 };
  const lat = { recordedAt: now, uptime: 103, networkIn: 4000, networkOut: 8000 };
  assert.deepEqual(hostNetworkSpeed(lat, prev, { now }), { in: 1000, out: 2000 });
  assert.deepEqual(hostNetworkSpeed({ ...lat, uptime: 1 }, prev, { now }), { in: null, out: null });
  assert.deepEqual(hostNetworkSpeed({ ...lat, networkSpeedIn: null, networkSpeedOut: null }, prev, { now }), { in: null, out: null });
  assert.equal(hostNetworkSampleAgeMs(lat, now + 1000), 1000);

  // Clock-skew immunity via server-calculated sample age + receipt stamp
  assertProperty("network-speed-clock-skew-and-non-negative", arb.tuple(arb.int(-3_600_000, 3_600_000), arb.nat(HOST_NETWORK_SAMPLE_MAX_AGE_MS), arb.nat(100_000)), ([skew, age, rate]) => {
    const receivedAt = now + skew;
    const [stamped] = stampHostNetworkMetrics([{ ...lat, networkSpeedIn: rate, networkSpeedOut: rate, networkSampleAgeMs: age }], receivedAt);
    const fresh = hostNetworkSpeed(stamped, undefined, { now: receivedAt });
    const expired = hostNetworkSpeed(stamped, undefined, { now: receivedAt + HOST_NETWORK_SAMPLE_MAX_AGE_MS + 1 });
    return fresh.in === rate && expired.in === null;
  });

  // Overflow-free host traffic threshold check at PB scale
  assert.equal(shouldExcludeHostForTraffic({ trafficFailoverEnabled: true, trafficLimit: 100_000_000_000_000, trafficFailoverThresholdPercent: 99 }, { bytesIn: 99_000_000_000_000, bytesOut: 0 }), true);
  assert.equal(shouldExcludeHostForTraffic({ trafficFailoverEnabled: true, trafficLimit: 100_000_000_000_000, trafficFailoverThresholdPercent: 99 }, { bytesIn: 98_999_999_999_999, bytesOut: 0 }), false);
  assert.equal(normalizeHostTrafficFailoverPercent(0), 1);
  assert.equal(hostTrafficExcluded({ trafficFailoverEnabled: true, trafficLimit: 10, trafficFailoverExcluded: true }), true);
  assert.equal(normalizeHostTrafficMeasureMode("outbound"), "outbound");
  assert.equal(normalizeHostTrafficMeasureMode("max"), "max");
  assert.equal(normalizeHostTrafficMeasureMode("invalid"), "both");
  assert.equal(normalizeHostTrafficResetDay(0), 1);
  assert.equal(normalizeHostTrafficResetDay(31), 28);
  assert.equal(normalizeHostTrafficResetDay(15), 15);
  assert.equal(hostTrafficUsageBytes({ bytesIn: 30, bytesOut: 70 }, "both"), 100);
  assert.equal(hostTrafficUsageBytes({ bytesIn: 30, bytesOut: 70 }, "outbound"), 70);
  assert.equal(hostTrafficUsageBytes({ bytesIn: 30, bytesOut: 70 }, "max"), 70);
  assert.equal(hostTrafficUsageBytes(null, "both"), 0);
  assert.equal(normalizeLinkProbeMethod("ping_tcp"), "ping_tcp");
  assert.equal(normalizeLinkProbeMethod("icmp_tcp"), "ping_tcp");
  assert.equal(normalizeLinkProbeMethod("icmp"), "ping_tcp");

  // Tunnel availability disables traffic-excluded hosts while port-forwarding remains unaffected
  const trafficExclHost = { id: 1, name: "Entry-1", isOnline: true, trafficLimit: 1000, trafficFailoverEnabled: true, trafficFailoverExcluded: true };
  const okHost = { id: 2, name: "Exit-1", isOnline: true, trafficLimit: 0, trafficFailoverEnabled: false, trafficFailoverExcluded: false };
  const availIdx = buildLinkAvailabilityIndex({
    hosts: [trafficExclHost, okHost],
    tunnels: [{ id: 10, name: "T1", isEnabled: true, entryHostId: 1, exitHostId: 2 }],
    groups: [{ id: 20, name: "PF1", groupMode: "port", isEnabled: true, members: [{ memberType: "host", hostId: 1, isEnabled: true }] }],
  });
  assert.equal(availIdx.tunnelAvailabilityById.get(10)?.status, "unavailable");
  assert.equal(availIdx.groupAvailabilityById.get(20)?.status, "available");

  assertProperty("ip-canonical-and-bounded", arb.tuple(arb.array(arb.ip4(), 0, 20), arb.ip4()), ([list, primary]) => {
    const res = withHostPrimary(list, primary, "ipv4");
    return res.length <= MAX_HOST_ADDRESSES && res.includes(normalizeHostIp(primary, "ipv4"));
  });
  for (const bad of ["ftp://a.com", "https://user:pass@a.com", "https://a.com/?q=1", "https://a.com/#h", "https://a.com/`id`", "javascript:1"]) {
    assert.equal(normalizeAgentPanelUrl(bad), "");
  }
  assert.equal(hostAgentPanelUrlOverride({ agentPanelUrlEnabled: true, agentPanelUrl: "https://panel.test:54322///" }), "https://panel.test:54322");
  assert.throws(() => assertRuleWritable({ id: 2, role: "user" }, { userId: 2, rateLimitMbps: 10 }));
  assert.equal(ruleLimitReason({ trafficLimit: 100, trafficMode: "max" }, { bytesIn: 50, bytesOut: 100 }), "traffic_limit");
  assert.equal(ruleTrafficUsed("outbound", 50, 20), 20);
  assert.equal(Object.keys(countryLabelPoints).length, 249);
  assert.equal(normalizeHostCountryOverride("cn"), "CN");
  assert.equal(normalizeHostCountryOverride("XX"), null);
});

test("ruleTableLayout & hostTableLayout: idempotency, required-column protection, role isolation & retired migration", () => {
  const ruleIds = RULE_TABLE_COLUMNS.map((c) => c.id);
  const hostIds = HOST_TABLE_COLUMNS.map((c) => c.id);
  const ruleLayoutArb = arb.record({
    order: arb.array(arb.oneOf(...ruleIds, "groups" as any), 0, ruleIds.length),
    hidden: arb.array(arb.oneOf(...ruleIds, "groups" as any), 0, ruleIds.length),
    widths: arb.record({ name: arb.int(48, 1200), status: arb.int(48, 1200), entry: arb.int(48, 1200) }),
  });
  assertProperty("rule-table-layout-invariants", ruleLayoutArb, (raw) => {
    const norm = normalizeRuleTableLayout(raw);
    assert.deepEqual(normalizeRuleTableLayout(norm), norm);
    assert.deepEqual(normalizeRuleTableLayout(JSON.stringify(norm)), norm);
    assert.equal(norm.order.length, RULE_TABLE_COLUMNS.length);
    assert.equal(new Set(norm.order).size, RULE_TABLE_COLUMNS.length);
    assert.ok(!norm.hidden.includes("name") && !norm.hidden.includes("actions"));
    for (const c of RULE_TABLE_COLUMNS) {
      const w = norm.widths[c.id];
      if (w !== undefined) assert.ok(w >= c.min && w <= c.max);
    }
    assert.ok(!ruleTableColumns(norm, false, true).some((c) => c.id === "owner"));
    assert.ok(ruleTableColumns(norm, true, true).some((c) => c.id === "owner"));
  });

  const hostLayoutArb = arb.record({
    order: arb.array(arb.oneOf(...hostIds), 0, hostIds.length),
    hidden: arb.array(arb.oneOf(...hostIds), 0, hostIds.length),
    widths: arb.record({ name: arb.int(48, 1200), cpu: arb.int(48, 1200) }),
  });
  assertProperty("host-table-layout-invariants", hostLayoutArb, (raw) => {
    const norm = normalizeHostTableLayout(raw);
    assert.deepEqual(normalizeHostTableLayout(norm), norm);
    assert.equal(norm.order.length, HOST_TABLE_COLUMNS.length);
    assert.ok(!norm.hidden.includes("name") && !norm.hidden.includes("actions"));
    for (const c of HOST_TABLE_COLUMNS) {
      const w = norm.widths[c.id];
      if (w !== undefined) assert.ok(w >= c.min && w <= c.max);
    }
    assert.equal(hostTableColumns(norm, true).length, HOST_TABLE_COLUMNS.length);
  });

  // Safety: strict schemas reject unknown fields, retired columns, floats & oversize inputs
  assert.equal(ruleTableLayoutSchema.safeParse({ ...defaultRuleTableLayout(), extra: 1 }).success, false);
  assert.equal(ruleTableLayoutSchema.safeParse({ ...defaultRuleTableLayout(), hidden: ["groups"] }).success, false);
  assert.equal(hostTableLayoutSchema.safeParse({ ...defaultHostTableLayout(), widths: { name: 120.5 } }).success, false);
  assert.deepEqual(normalizeRuleTableLayout(" ".repeat(20_000)), defaultRuleTableLayout());
  assert.deepEqual(normalizeHostTableLayout("x".repeat(16_385)), defaultHostTableLayout());
});
