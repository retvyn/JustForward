import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { arb, assertProperty, commands, createRng, runCommands, type Command } from "./propCheck";
import { applyTrafficMultiplier, formatTrafficMultiplier, normalizeTrafficMultiplier, TRAFFIC_MULTIPLIER_MAX, TRAFFIC_MULTIPLIER_MIN, trafficMultiplierFromInput, trafficMultiplierToInputValue } from "./trafficMultiplier";
import { formatVersionLabel, isReleaseSemver, resolveRuntimeVersions } from "./versions";
import { buildLinkAvailabilityIndex, forwardGroupDdnsHostValue, forwardGroupRouteMembers, forwardGroupSelfTestSource, LINK_PROBE_FRESH_MS, normalizeForwardGroupRecordType, resolveFreshLinkProbe, resolveLinkAvailability, splitForwardGroupDdnsValues } from "./forwardGroup";
import { getNetworkTestHeadlineLatencyMs, isRuleLatencyReportMethodCompatible, linkProbeMethodForProtocol, networkTestSummary, normalizeLinkProbeMethod, normalizeRuleLatencyProbeMethod, ruleLatencyProbeMethodForProtocol } from "./diagnostics";
import { combineAgentProbeCounts, hasAgentProbeCounter, isAgentTcpingResult, isRuleTaskPortConflict, isSelfTestMeta, normalizeAgentProbeCounts } from "./agentDtos";
import { assertRuleWritable, DEFAULT_FORWARD_PROTOCOL_SETTINGS, FORWARD_TYPES, FORWARD_TYPE_LABELS, formatForwardRuleProtocol, formatTunnelProtocolShort, forwardRuleProtocols, getTunnelEngineByMode, isForwardProtocolEnabled, isForwardRuleProtocolTcpEnabled, isForwardRuleProtocolUdpEnabled, isJustForwardTunnelProtocol, isTunnelRelayFailover, JUSTFORWARD_TCP_MODES, JUSTFORWARD_TUNNEL_PROTOCOLS, justForwardTunnelTcpMode, normalizeForwardProtocolSettings, normalizeForwardRuleProtocol, normalizeJustForwardTcpMode, ruleLimitReason, ruleTrafficUsed, TUNNEL_ENGINES, TUNNEL_PROTOCOLS, tunnelRelayFailoverSupported } from "./forwardTypes";
import { AGENT_INSTALLER_RAW_URL, applyGithubAccelerator, buildAgentInstallerCommand, buildDockerComposePanelCommand, dockerImageCandidatesForVersion, effectiveGithubAccelerator, GHCR_DOCKER_IMAGE, githubDownloadCandidates, isGithubDownloadUrl, normalizeGithubAcceleratorUrl, panelUpdateGithubAccelerator, shellSingleQuote } from "./githubAccelerator";
import { billingAddMonthsClamped, billingCalendarParts, billingDateTime, billingDaysInMonth, billingMonthlyBoundary, billingMonthStart, billingStartOfCalendarDay, operationsDate, operationsDay, operationsRange } from "./billingTime";
import { pageResult, pageWindowForTotal } from "./const";
import { BUILTIN_AVATARS, builtinAvatarForSeed, builtinAvatarPath, builtinAvatarValue, isBuiltinAvatarValue, isIdenticonAvatarValue, isValidAvatarValue, isValidBrandLogoValue, migrateLegacyAvatarValue, normalizeAvatarValue, randomBuiltinAvatarValue, renderIdenticonSvg } from "./avatar";
import { countryLabelPoints, HOST_NETWORK_SAMPLE_MAX_AGE_MS, hostAgentPanelUrlOverride, hostNetworkSampleAgeMs, hostNetworkSpeed, hostTrafficExcluded, hostTrafficUsageBytes, MAX_HOST_ADDRESSES, normalizeAgentPanelUrl, normalizeHostCountryOverride, normalizeHostIp, normalizeHostTrafficFailoverPercent, normalizeHostTrafficMeasureMode, normalizeHostTrafficResetDay, shouldExcludeHostForTraffic, stampHostNetworkMetrics, withHostPrimary } from "./hostMeta";
import { defaultHostTableLayout, defaultRuleTableLayout, HOST_TABLE_COLUMNS, hostTableColumns, hostTableLayoutSchema, normalizeHostTableLayout, normalizeRuleTableLayout, RULE_TABLE_COLUMNS, ruleTableColumns, ruleTableLayoutSchema } from "./tableLayout";

test("propCheck engine: deterministic PRNG, shrinking & stateful commands", () => {
  const r1 = createRng(2026), r2 = createRng(2026);
  for (let i = 0; i < 64; i++) assert.equal(r1.nextU32(), r2.nextU32());
  assertProperty("combinators-well-typed", arb.record({ i: arb.int(-10, 10), n: arb.nat(20), u: arb.safeUint(), b: arb.bool(), s: arb.string(0, 8), a: arb.ascii(0, 8), h: arb.hex(1, 8), p: arb.port(), v4: arb.ip4(), v6: arb.ip6(), c: arb.cidr() }), (x) =>
    x.i >= -10 && x.i <= 10 && x.n >= 0 && Number.isSafeInteger(x.u) && x.u >= 0 && /^[\x20-\x7e]*$/.test(x.a) && /^[0-9a-f]+$/.test(x.h) && x.p >= 1 && x.p <= 65535 && /^(\d{1,3}\.){3}\d{1,3}$/.test(x.v4) && x.v6.includes(":") && x.c.includes("/"));
  assert.throws(() => assertProperty("min-int", arb.int(0, 5000), (n) => n < 37, { runs: 250, seed: 77 }), /seed=77.*Counterexample: 37/s);
  type State = { count: number };
  const cmdArbs = [arb.constant<Command<State, State>>({ name: "inc", run(m, r) { m.count++; r.count++; assert.ok(r.count < 3); } }), arb.constant<Command<State, State>>({ name: "noop", run() {} })];
  assert.throws(() => assertProperty("min-cmds", commands(cmdArbs, 1, 15), (cs) => runCommands(() => ({ model: { count: 0 }, real: { count: 0 } }), cs), { runs: 250, seed: 99 }), /Counterexample: \[\{"name":"inc"\},\{"name":"inc"\},\{"name":"inc"\}\]/);
});

test("trafficMultiplier & versions: exact BigInt parity, IEEE-754 TB regressions & semver", () => {
  for (const [b, m, exp] of [[3_603_600_422_150, 4999, 180_143_985_103_279], [11_766_426_198_350, 1531, 180_143_985_096_739], [29_473_379_084_437, 1531, 451_237_433_782_730], [178_360_381_282_050, 101, 180_143_985_094_871], [7_205_759_403_792_793, 100, 7_205_759_403_792_793]]) assert.equal(applyTrafficMultiplier(b, m), exp);
  for (const bad of [NaN, Infinity, -Infinity, -100, 0]) assert.equal(applyTrafficMultiplier(bad, 250), 0);
  assert.deepEqual([100, 150, 125].map(formatTrafficMultiplier), ["1x", "1.5x", "1.25x"]);
  assertProperty("multiplier-clamping-roundtrip", arb.int(-10_000, 20_000), (raw) => { const n = normalizeTrafficMultiplier(raw); return n >= TRAFFIC_MULTIPLIER_MIN && n <= TRAFFIC_MULTIPLIER_MAX && trafficMultiplierFromInput(trafficMultiplierToInputValue(n)) === n; });
  assertProperty("applyTrafficMultiplier-exact-and-monotonic", arb.tuple(arb.safeUint(), arb.safeUint(), arb.int(1, 5000), arb.int(1, 5000)), ([b1, b2, m1, m2]) => {
    const loB = Math.min(b1, b2), hiB = Math.max(b1, b2), loM = Math.min(m1, m2), hiM = Math.max(m1, m2), exact = (BigInt(loB) * BigInt(loM) + 50n) / 100n, actual = applyTrafficMultiplier(loB, loM);
    if (exact <= BigInt(Number.MAX_SAFE_INTEGER)) assert.equal(BigInt(actual), exact); else assert.equal(actual, Number(exact));
    assert.equal(applyTrafficMultiplier(loB, 100), loB);
    assert.ok(actual <= applyTrafficMultiplier(hiB, loM) && actual <= applyTrafficMultiplier(loB, hiM));
  }, { runs: 500, seed: 101 });

  assertProperty("semver-valid-and-label-idempotent", arb.tuple(arb.nat(99), arb.nat(99), arb.nat(99), arb.oneOf("", "-rc.1", "-beta.2")), ([maj, min, pat, pre]) => {
    const raw = `${maj}.${min}.${pat}${pre}`, ok = raw !== "0.0.0-dev";
    return isReleaseSemver(raw) === ok && isReleaseSemver(`v${raw}`) === ok && formatVersionLabel(raw) === `v${raw}` && formatVersionLabel(`V${raw}`) === `v${raw}`;
  });
  for (const bad of ["", null, undefined, "dev", "vdev", "0.0.0-dev", "1.2", "1.2.3..4", "1.2.3_rc", "main"]) assert.equal(isReleaseSemver(bad), false);
  assert.deepEqual([formatVersionLabel("vdev"), formatVersionLabel("   ")], ["dev", ""]);
  assert.deepEqual(resolveRuntimeVersions({}), { appVersion: "dev", agentVersion: "dev" });
  assert.deepEqual(resolveRuntimeVersions({ JUSTFORWARD_IMAGE_VERSION: "v0.2.0" }), { appVersion: "0.2.0", agentVersion: "0.2.0" });
  assert.deepEqual(resolveRuntimeVersions({ JUSTFORWARD_APP_VERSION: "v1.2.3", JUSTFORWARD_VERSION: "0.3.0", JUSTFORWARD_AGENT_VERSION: "dev" }), { appVersion: "1.2.3", agentVersion: "dev" });
});

test("forwardGroup & linkAvailability: probe freshness, topology index, route order & DDNS", () => {
  const now = 1_800_000_000_000;
  assertProperty("fresh-probe-window", arb.tuple(arb.int(-120_000, LINK_PROBE_FRESH_MS + 120_000), arb.nat(2000), arb.bool()), ([ageMs, lat, to]) =>
    resolveFreshLinkProbe({ latestLatencyAt: now - ageMs, latestLatencyMs: lat, latestLatencyIsTimeout: to }, now) === (!(ageMs >= -60_000 && ageMs <= LINK_PROBE_FRESH_MS) ? null : to ? "unavailable" : "available"));
  assert.equal(resolveLinkAvailability({ label: "隧道", enabled: false, probe: { latestLatencyAt: now, latestLatencyMs: 5 }, hostsLoaded: true }, now).status, "disabled");
  assert.equal(resolveLinkAvailability({ label: "隧道", enabled: true, configurationValid: false, probe: { latestLatencyAt: now, latestLatencyMs: 5 }, hostsLoaded: true }, now).status, "unavailable");
  const probeAvail = resolveLinkAvailability({ label: "隧道", enabled: true, probe: { latestLatencyAt: now - 5_000, latestLatencyMs: 12 }, hostsLoaded: true, requiredNodes: [{ id: 1, available: false }] }, now);
  assert.deepEqual([probeAvail.status, probeAvail.source, resolveLinkAvailability({ label: "隧道", enabled: true, hostsLoaded: false }, now).status], ["available", "probe", "pending"]);

  const idx = buildLinkAvailabilityIndex({
    now,
    hosts: [{ id: 1, isOnline: true, ip: "1.1.1.1" }, { id: 2, isOnline: false, ip: "2.2.2.2" }, { id: 3, isOnline: true, ip: "3.3.3.3" }, { id: 4, isOnline: true, ip: "4.4.4.4" }],
    tunnels: [{ id: 10, isEnabled: true, hopHostIds: [1, 2, 3, 4], relayMode: "failover", entryHostId: 1, exitHostId: 4 }, { id: 11, isEnabled: true, entryHostId: 1, exitHostId: 2 }],
    groups: [
      { id: 20, groupMode: "chain", isEnabled: true, members: [{ id: 1, tunnelId: 10, isEnabled: true }, { id: 2, hostId: 3, isEnabled: true }] },
      { id: 21, groupMode: "entry", isEnabled: true, domain: "in.example.com", recordType: "A", chinaHealthCheckEnabled: true, members: [{ id: 5, hostId: 1, isEnabled: true, chinaHealthStatus: "healthy" }, { id: 6, hostId: 2, isEnabled: true, chinaHealthStatus: "unhealthy" }] },
      { id: 22, groupMode: "port", isEnabled: true, members: [{ id: 7, hostId: 1, isEnabled: true }] },
      { id: 23, groupMode: "port", isEnabled: true, members: [{ id: 8, hostId: 1, isEnabled: true }, { id: 9, hostId: 3, isEnabled: true }] },
      { id: 24, groupMode: "port", isEnabled: true, members: [{ id: 10, hostId: 1, isEnabled: true }, { id: 11, hostId: 2, isEnabled: true }] },
      { id: 25, groupMode: "port", isEnabled: true, members: [{ id: 12, hostId: 2, isEnabled: true }] },
    ],
  });
  assert.deepEqual([idx.tunnelAvailabilityById.get(10)?.status, idx.tunnelAvailabilityById.get(10)?.available, idx.tunnelAvailabilityById.get(11)?.status], ["degraded", true, "unavailable"]);
  assert.deepEqual([20, 21, 22, 23, 24, 25].map((id) => idx.groupAvailabilityById.get(id)?.status), ["available", "available", "available", "available", "degraded", "unavailable"]);
  assert.deepEqual([21, 23, 24].map((id) => [...(idx.groupAvailabilityById.get(id)?.usableMemberIds || [])]), [[5], [8, 9], [10]]);

  const memberArb = arb.record({ id: arb.int(1, 50), priority: arb.int(0, 10), isEnabled: arb.oneOf<boolean | number | string>(true, false, 0, 1, "0", "false"), online: arb.bool() });
  assertProperty("group-route-order-invariants", arb.tuple(arb.array(memberArb, 0, 12), arb.int(0, 50), arb.oneOf("failover", "chain")), ([raw, activeId, groupMode]) => {
    const members = raw.map((m, i) => ({ id: m.id * 100 + i + 1, priority: m.priority, isEnabled: m.isEnabled, host: { isOnline: m.online } }));
    const snap = members.map((m) => m.id), ordered = forwardGroupRouteMembers({ groupMode, activeMemberId: activeId, members });
    assert.deepEqual(members.map((m) => m.id), snap);
    for (const m of ordered) assert.ok(![false, 0, "0", "false"].includes(m.isEnabled));
    if (groupMode === "chain") for (let i = 1; i < ordered.length; i++) assert.ok(ordered[i - 1].priority < ordered[i].priority || (ordered[i - 1].priority === ordered[i].priority && ordered[i - 1].id < ordered[i].id));
    else if (ordered.some((m) => m.id === activeId)) assert.equal(ordered[0].id, activeId);
  });
  assert.equal(forwardGroupSelfTestSource({ batchId: "pe-1", hostId: 1, requestMessage: JSON.stringify({ kind: "forward-group" }) }), null);
  assert.deepEqual(forwardGroupSelfTestSource({ hostId: 2, requestMessage: JSON.stringify({ kind: "forward-group", sourceLabel: "备", targetLabel: "规" }) }), { hostId: 2, label: "备", targetLabel: "规" });
  assert.deepEqual([normalizeForwardGroupRecordType("aaaa"), splitForwardGroupDdnsValues("1.1.1.1, 2001:db8::1, 1.1.1.1"), forwardGroupDdnsHostValue({ ip: "1.1.1.1", ipv6: "2001:db8::1" }, "BOTH")], ["AAAA", ["1.1.1.1", "2001:db8::1"], "1.1.1.1,2001:db8::1"]);
});

test("diagnostics, agentDtos & forwardTypes: probes, ratio math, output parsing & protocols", () => {
  assertProperty("udp-never-uses-icmp-or-tcping", arb.oneOf("tcp", "udp", "both", "TCP+UDP", "UDP/TCP", "invalid", ""), (proto) => {
    const u = normalizeForwardRuleProtocol(proto) === "udp";
    return linkProbeMethodForProtocol(proto) === (u ? "connect" : "tcp") && ruleLatencyProbeMethodForProtocol(proto) === (u ? "connect" : "tcping")
      && isRuleLatencyReportMethodCompatible(proto, "tcping") === !u && isRuleLatencyReportMethodCompatible(proto, "connect") && (!u || !isRuleLatencyReportMethodCompatible(proto, "tcp"));
  });
  assert.deepEqual([normalizeLinkProbeMethod("udp"), normalizeLinkProbeMethod("icmp"), normalizeRuleLatencyProbeMethod("tcp")], ["connect", "ping_tcp", "tcping"]);
  assert.deepEqual(combineAgentProbeCounts([{ probeCount: 100, probeSuccesses: 29, isTimeout: false }, { probeCount: 100, probeSuccesses: 100, isTimeout: false }]), { probeCount: 100, probeSuccesses: 29 });
  assertProperty("probe-counts-bounded", arb.tuple(arb.int(1, 1024), arb.int(0, 1024), arb.bool()), ([c, s, to]) => {
    const n = normalizeAgentProbeCounts({ probeCount: c, probeSuccesses: s, isTimeout: to }, { legacyZeroAsSuccess: false });
    return n.probeCount >= 1 && n.probeCount <= 1024 && n.probeSuccesses >= 0 && n.probeSuccesses <= n.probeCount;
  });
  assert.deepEqual([
    hasAgentProbeCounter({ probeCounterEpoch: "e1", probeTotalCount: 10, probeTotalSuccesses: 11 }),
    isAgentTcpingResult({ ruleId: 1, probeCount: 4, probeSuccesses: 3, probeCounterEpoch: "ep1", probeTotalCount: 10, probeTotalSuccesses: 9 }),
    isAgentTcpingResult({ ruleId: 1, probeCount: 4, probeSuccesses: 2, probeCounterEpoch: "ep1", probeTotalCount: 10, probeTotalSuccesses: 9 }),
    isSelfTestMeta({ kind: "tunnel-hop-summary", tunnelId: 1 }), isSelfTestMeta({ kind: "forward-chain", groupId: 3 }), isRuleTaskPortConflict("EADDRINUSE"),
  ], [false, true, false, false, true, true]);
  assert.deepEqual([
    getNetworkTestHeadlineLatencyMs("ping", "4 packets transmitted, 4 received, 0% packet loss\nrtt min/avg/max/mdev = 2.8/3.02/3.2/0.1 ms"),
    getNetworkTestHeadlineLatencyMs("tcp", "TCP 1.1.1.1:443 连接成功\n连接延迟：7.2ms"),
    getNetworkTestHeadlineLatencyMs("tcp", "TCP 1.1.1.1:443 连接失败或超时\n耗时: 10002 ms"),
    getNetworkTestHeadlineLatencyMs("mtr", "  1.|-- ??? 100.0% 10 0.0 0.0\n  2.|-- 1.1.1.1 0.0% 10 2.8 3.4"),
    getNetworkTestHeadlineLatencyMs("traceroute6", " 1 2001:db8::1 2.0 ms\n 2 * * *"),
  ], [3.02, 7.2, null, 3.4, null]);
  assert.ok(networkTestSummary("traceroute", Array.from({ length: 80 }, (_, i) => ` ${i + 1} 10.0.0.1 1.0 ms`).join("\n")).hops.length <= 64);

  assert.deepEqual([[...FORWARD_TYPES], FORWARD_TYPE_LABELS.justforward, [...JUSTFORWARD_TCP_MODES], [...TUNNEL_ENGINES], [...JUSTFORWARD_TUNNEL_PROTOCOLS], TUNNEL_PROTOCOLS.length], [["iptables", "nftables", "realm", "socat", "gost", "justforward"], "JustForward", ["sockmap", "tc_l4"], ["gost", "realm", "justforward"], ["jf_tc_l4"], 11]);
  assert.deepEqual(["tc_l4", "TC_L4", "sockmap", "unknown"].map((m) => normalizeJustForwardTcpMode(m)), ["tc_l4", "tc_l4", "sockmap", "sockmap"]);
  assert.deepEqual(["realm_wss", "jf_sockmap", "jf_tc_l4", "mtls"].map(getTunnelEngineByMode), ["realm", "justforward", "justforward", "gost"]);
  assert.deepEqual([isJustForwardTunnelProtocol("jf_tc_l4"), isJustForwardTunnelProtocol("jf_sockmap"), justForwardTunnelTcpMode("jf_tc_l4"), justForwardTunnelTcpMode("jf_sockmap"), formatTunnelProtocolShort("realm_ws"), formatTunnelProtocolShort("jf_sockmap"), formatForwardRuleProtocol("TCP+UDP")], [true, true, "tc_l4", "sockmap", "WS", "JustForward", "TCP + UDP"]);
  assert.deepEqual(
    ["jf_tc_l4", "jf_sockmap", "JF_TC_L4", "justforward", "tls", "mtcp", "realm_tls", "realm_tcp", ""].map(tunnelRelayFailoverSupported),
    [true, true, true, true, true, true, false, false, false],
  );
  const fourHops = [{ hostId: 1 }, { hostId: 2 }, { hostId: 3 }, { hostId: 4 }];
  const threeHops = [{ hostId: 1 }, { hostId: 2 }, { hostId: 3 }];
  assert.deepEqual([
    isTunnelRelayFailover({ relayMode: "failover", mode: "jf_tc_l4" }, fourHops),
    isTunnelRelayFailover({ relayMode: "failover", mode: "jf_sockmap" }, fourHops),
    isTunnelRelayFailover({ relayMode: "failover", mode: "jf_tc_l4" }, threeHops),
    isTunnelRelayFailover({ relayMode: "chain", mode: "jf_tc_l4" }, fourHops),
    isTunnelRelayFailover({ relayMode: "failover", mode: "realm_tls" }, fourHops),
  ], [true, true, false, false, false]);
  assertProperty("l4-protocol-consistency", arb.oneOf("tcp", "udp", "both", "TCP+UDP", "udp_tcp", "TCP/UDP", "bad", ""), (p) => {
    const list = forwardRuleProtocols(p);
    return list.includes("tcp") === isForwardRuleProtocolTcpEnabled(p) && list.includes("udp") === isForwardRuleProtocolUdpEnabled(p);
  });
  const ns = normalizeForwardProtocolSettings({ iptables: false, tls: "false", nginx: true, justforward: true });
  assert.deepEqual(["nginx" in ns, isForwardProtocolEnabled(ns, "tls"), isForwardProtocolEnabled(DEFAULT_FORWARD_PROTOCOL_SETTINGS, "mtcp")], [false, false, true]);
  assert.throws(() => assertRuleWritable({ id: 2, role: "user" }, { userId: 2, rateLimitMbps: 10 }));
  assert.deepEqual([ruleLimitReason({ trafficLimit: 100, trafficMode: "max" }, { bytesIn: 50, bytesOut: 100 }), ruleTrafficUsed("outbound", 50, 20)], ["traffic_limit", 20]);
});

test("githubAccelerator: URL normalization, fallback candidates, Docker & shell safety", () => {
  assert.deepEqual([normalizeGithubAcceleratorUrl("https://mirror.example.com///"), normalizeGithubAcceleratorUrl("https://mirror.example.com/prefix/")], ["https://mirror.example.com", "https://mirror.example.com/prefix"]);
  for (const bad of ["", "ftp://mirror.example.com", "javascript:alert(1)", "https://mirror.example.com?a=1", "https://mirror.example.com#frag", "https://u:p@mirror.example.com", "https://mirror.example.com/a b", "https://mirror.example.com/https://github.com/retvyn/JustForward", "https://mirror.example.com/http://github.com"]) {
    assert.equal(normalizeGithubAcceleratorUrl(bad), "", bad);
  }
  const accel = effectiveGithubAccelerator({ enabled: true, url: "https://mirror.example.com/" }), accelScript = `https://mirror.example.com/${AGENT_INSTALLER_RAW_URL}`;
  assert.deepEqual([isGithubDownloadUrl(AGENT_INSTALLER_RAW_URL), isGithubDownloadUrl("https://example.com/file.bin"), accel, panelUpdateGithubAccelerator({ enabled: true, url: "https://mirror.example.com", panelUpdateEnabled: false })], [true, false, { enabled: true, url: "https://mirror.example.com" }, { enabled: false, url: "https://mirror.example.com" }]);
  assert.deepEqual([applyGithubAccelerator(AGENT_INSTALLER_RAW_URL, accel), applyGithubAccelerator(accelScript, accel), githubDownloadCandidates(AGENT_INSTALLER_RAW_URL, accel), dockerImageCandidatesForVersion("0.1.0"), dockerImageCandidatesForVersion("1.0.0", "registry.local:5000/jf:latest")], [accelScript, accelScript, [accelScript, AGENT_INSTALLER_RAW_URL], [`${GHCR_DOCKER_IMAGE}:v0.1.0`], ["registry.local:5000/jf:v1.0.0"]]);
  assertProperty("docker-compose-command-no-injection", arb.string(1, 32), (raw) => {
    const cmd = buildDockerComposePanelCommand({ targetVersion: raw }), m = cmd.match(/:v([0-9A-Za-z._-]+)#/);
    return cmd === "docker compose pull && docker compose up -d" || (m !== null && !/[;&|`$<>()\n\r]/.test(m[1]));
  });
  assertProperty("shell-single-quote-safe", arb.string(0, 30), (raw) => { const q = shellSingleQuote(raw); return q.startsWith("'") && q.endsWith("'") && !q.replace(/'\\''/g, "").slice(1, -1).includes("'"); });
  const cmds = [
    buildAgentInstallerCommand({ action: "install", panelUrl: "https://p.example.com", token: "tok'1" }),
    buildAgentInstallerCommand({ action: "install", panelUrl: "https://p.example.com", token: "tok'1", accelerator: accel }),
    buildAgentInstallerCommand({ action: "uninstall", panelUrl: "https://p.example.com", accelerator: accel }),
  ];
  assert.ok(cmds[0].includes(AGENT_INSTALLER_RAW_URL) && cmds[0].includes("'tok'\\''1'") && !/--github-accelerator/.test(cmds[0]));
  assert.ok(cmds[1].includes(accelScript) && cmds[1].includes("--github-accelerator 'https://mirror.example.com'") && cmds[2].includes("--uninstall") && !cmds[2].includes("--github-accelerator"));
  for (const cmd of cmds) assert.equal(spawnSync("sh", ["-n", "-c", cmd], { encoding: "utf8" }).status, 0);
});

test("billingTime, pagination & avatar: UTC+8 arithmetic, bounds & SVG identicon safety", () => {
  const now = Date.parse("2026-10-16T17:00:00Z") / 1000;
  assert.deepEqual([operationsDate(now), operationsDay(now), operationsRange("2026-09-18", "2026-10-17", now).end - operationsRange("2026-09-18", "2026-10-17", now).start], ["2026-10-17", Date.parse("2026-10-16T16:00:00Z") / 1000, 30 * 86400]);
  for (const [f, t] of [["2026-02-31", "2026-10-17"], ["2026-09-17", "2026-10-17"], ["2026-10-17", "2026-10-18"], ["2026-10-17", "2026-10-16"]]) assert.throws(() => operationsRange(f, t, now));
  assertProperty("billing-date-roundtrip", arb.tuple(arb.int(2020, 2035), arb.int(1, 12), arb.int(1, 28), arb.int(0, 23), arb.int(0, 59)), ([y, mo, d, h, mi]) => {
    const p = billingCalendarParts(billingDateTime(y, mo, d, h, mi, 0));
    return p.year === y && p.month === mo && p.day === d && p.hour === h && p.minute === mi;
  });
  assert.deepEqual([billingCalendarParts(billingAddMonthsClamped(billingDateTime(2026, 1, 31), 1)).day, billingStartOfCalendarDay("2026-10-16T17:00:00Z").toISOString(), billingMonthStart("2026-10-16T17:00:00Z").toISOString(), billingMonthlyBoundary("2026-06-05T00:00:00Z", 1).toISOString()], [billingDaysInMonth(2026, 2), "2026-10-16T16:00:00.000Z", "2026-09-30T16:00:00.000Z", "2026-05-31T16:00:00.000Z"]);
  assertProperty("pagination-window-bounds", arb.tuple(arb.int(-5, 50), arb.int(-5, 200), arb.int(-10, 500)), ([page, pageSize, total]) => {
    const w = pageWindowForTotal({ page, pageSize }, total), r = pageResult([], total, { page, pageSize });
    return w.page >= 1 && w.page <= r.totalPages && w.pageSize >= 1 && w.pageSize <= 100 && w.offset === (w.page - 1) * w.pageSize;
  });

  assert.equal(new Set(BUILTIN_AVATARS.map((a) => builtinAvatarPath(builtinAvatarValue(a.id)))).size, 20);
  for (const bad of ["builtin:unknown", "builtin:../x", "https://evil.test/a.png", "javascript:alert(1)", "data:image/svg+xml;base64,PHN2Zz4=", "identicon:bad/seed", `data:image/png;base64,${"YQ==".repeat(20_000)}`]) {
    assert.deepEqual([isValidAvatarValue(bad), normalizeAvatarValue(bad)], [false, null]);
    assert.match(builtinAvatarPath(bad, "u1"), /^data:image\/svg\+xml;utf8,/);
  }
  assert.equal(isValidBrandLogoValue(`data:image/png;base64,${"YQ==".repeat(40_000)}`), false);
  for (const old of ["avataaars:u", "multiavatar:u", "preset:u"]) assert.equal(migrateLegacyAvatarValue(old), builtinAvatarForSeed("u"));
  assert.equal(migrateLegacyAvatarValue("data:image/webp;base64,YQ=="), "data:image/webp;base64,YQ==");
  assertProperty("identicon-svg-valid-and-random-excludes", arb.ascii(1, 20), (seed) => {
    const cur = builtinAvatarForSeed(seed), rnd = randomBuiltinAvatarValue(cur);
    return (renderIdenticonSvg(seed).match(/<rect /g) || []).length >= 5 && isIdenticonAvatarValue(rnd) && isBuiltinAvatarValue(rnd) && rnd !== cur;
  });
});

test("hostMeta & tableLayout: network speed, traffic policy, addresses, geo & layout schemas", () => {
  const now = 1_800_000_000_000, prev = { recordedAt: now - 3000, uptime: 100, networkIn: 1000, networkOut: 2000 }, lat = { recordedAt: now, uptime: 103, networkIn: 4000, networkOut: 8000 };
  assert.deepEqual([hostNetworkSpeed(lat, prev, { now }), hostNetworkSpeed({ ...lat, uptime: 1 }, prev, { now }), hostNetworkSpeed({ ...lat, networkSpeedIn: null, networkSpeedOut: null }, prev, { now }), hostNetworkSampleAgeMs(lat, now + 1000)], [{ in: 1000, out: 2000 }, { in: null, out: null }, { in: null, out: null }, 1000]);
  assertProperty("network-speed-clock-skew-and-non-negative", arb.tuple(arb.int(-3_600_000, 3_600_000), arb.nat(HOST_NETWORK_SAMPLE_MAX_AGE_MS), arb.nat(100_000)), ([skew, age, rate]) => {
    const receivedAt = now + skew, [stamped] = stampHostNetworkMetrics([{ ...lat, networkSpeedIn: rate, networkSpeedOut: rate, networkSampleAgeMs: age }], receivedAt);
    return hostNetworkSpeed(stamped, undefined, { now: receivedAt }).in === rate && hostNetworkSpeed(stamped, undefined, { now: receivedAt + HOST_NETWORK_SAMPLE_MAX_AGE_MS + 1 }).in === null;
  });
  assert.deepEqual([
    shouldExcludeHostForTraffic({ trafficFailoverEnabled: true, trafficLimit: 100_000_000_000_000, trafficFailoverThresholdPercent: 99 }, { bytesIn: 99_000_000_000_000, bytesOut: 0 }),
    shouldExcludeHostForTraffic({ trafficFailoverEnabled: true, trafficLimit: 100_000_000_000_000, trafficFailoverThresholdPercent: 99 }, { bytesIn: 98_999_999_999_999, bytesOut: 0 }),
    normalizeHostTrafficFailoverPercent(0), hostTrafficExcluded({ trafficFailoverEnabled: true, trafficLimit: 10, trafficFailoverExcluded: true }),
    ...["outbound", "max", "invalid"].map(normalizeHostTrafficMeasureMode), ...[0, 31, 15].map(normalizeHostTrafficResetDay),
    ...["both", "outbound", "max"].map((m) => hostTrafficUsageBytes({ bytesIn: 30, bytesOut: 70 }, m)), hostTrafficUsageBytes(null, "both"),
  ], [true, false, 1, true, "outbound", "max", "both", 1, 28, 15, 100, 70, 70, 0]);

  const availIdx = buildLinkAvailabilityIndex({
    hosts: [{ id: 1, isOnline: true, trafficLimit: 1000, trafficFailoverEnabled: true, trafficFailoverExcluded: true }, { id: 2, isOnline: true, trafficLimit: 0, trafficFailoverEnabled: false, trafficFailoverExcluded: false }],
    tunnels: [{ id: 10, isEnabled: true, entryHostId: 1, exitHostId: 2 }], groups: [{ id: 20, groupMode: "port", isEnabled: true, members: [{ hostId: 1, isEnabled: true }] }],
  });
  assert.deepEqual([availIdx.tunnelAvailabilityById.get(10)?.status, availIdx.groupAvailabilityById.get(20)?.status], ["unavailable", "available"]);
  assertProperty("ip-canonical-and-bounded", arb.tuple(arb.array(arb.ip4(), 0, 20), arb.ip4()), ([list, primary]) => { const res = withHostPrimary(list, primary, "ipv4"); return res.length <= MAX_HOST_ADDRESSES && res.includes(normalizeHostIp(primary, "ipv4")); });
  for (const bad of ["ftp://a.com", "https://user:pass@a.com", "https://a.com/?q=1", "https://a.com/#h", "https://a.com/`id`", "javascript:1"]) assert.equal(normalizeAgentPanelUrl(bad), "");
  assert.deepEqual([hostAgentPanelUrlOverride({ agentPanelUrlEnabled: true, agentPanelUrl: "https://panel.test:54322///" }), Object.keys(countryLabelPoints).length, normalizeHostCountryOverride("cn"), normalizeHostCountryOverride("XX")], ["https://panel.test:54322", 249, "CN", null]);

  const ruleIds = RULE_TABLE_COLUMNS.map((c) => c.id), hostIds = HOST_TABLE_COLUMNS.map((c) => c.id);
  assertProperty("rule-table-layout-invariants", arb.record({ order: arb.array(arb.oneOf<string>(...ruleIds, "groups"), 0, ruleIds.length), hidden: arb.array(arb.oneOf<string>(...ruleIds, "groups"), 0, ruleIds.length), widths: arb.record({ name: arb.int(48, 1200), status: arb.int(48, 1200), entry: arb.int(48, 1200) }) }), (raw) => {
    const norm = normalizeRuleTableLayout(raw);
    assert.deepEqual(normalizeRuleTableLayout(norm), norm);
    assert.deepEqual(normalizeRuleTableLayout(JSON.stringify(norm)), norm);
    assert.ok(new Set(norm.order).size === RULE_TABLE_COLUMNS.length && !norm.hidden.includes("name") && !norm.hidden.includes("actions") && !ruleTableColumns(norm, false, true).some((c) => c.id === "owner") && ruleTableColumns(norm, true, true).some((c) => c.id === "owner"));
    for (const c of RULE_TABLE_COLUMNS) { const w = norm.widths[c.id]; if (w !== undefined) assert.ok(w >= c.min && w <= c.max); }
  });
  assertProperty("host-table-layout-invariants", arb.record({ order: arb.array(arb.oneOf(...hostIds), 0, hostIds.length), hidden: arb.array(arb.oneOf(...hostIds), 0, hostIds.length), widths: arb.record({ name: arb.int(48, 1200), cpu: arb.int(48, 1200) }) }), (raw) => {
    const norm = normalizeHostTableLayout(raw);
    assert.deepEqual(normalizeHostTableLayout(norm), norm);
    assert.ok(norm.order.length === HOST_TABLE_COLUMNS.length && !norm.hidden.includes("name") && !norm.hidden.includes("actions") && hostTableColumns(norm, true).length === HOST_TABLE_COLUMNS.length);
    for (const c of HOST_TABLE_COLUMNS) { const w = norm.widths[c.id]; if (w !== undefined) assert.ok(w >= c.min && w <= c.max); }
  });
  assert.deepEqual([ruleTableLayoutSchema.safeParse({ ...defaultRuleTableLayout(), extra: 1 }).success, ruleTableLayoutSchema.safeParse({ ...defaultRuleTableLayout(), hidden: ["groups"] }).success, hostTableLayoutSchema.safeParse({ ...defaultHostTableLayout(), widths: { name: 120.5 } }).success], [false, false, false]);
  assert.deepEqual([normalizeRuleTableLayout(" ".repeat(20_000)), normalizeHostTableLayout("x".repeat(16_385))], [defaultRuleTableLayout(), defaultHostTableLayout()]);
});
