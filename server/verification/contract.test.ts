import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { agentTokenFingerprint, decryptPayload, parseAgentAuthProof, signAgentAuthProof, signAgentChallengeAuthProof } from "../agentCrypto";
import { buildPortForwardSpec, countingRuleModeForForwardType } from "../agentHeartbeatRoute";
import { AGENT_UPGRADE_REQUEST_TTL_MS, evaluateCanaryUpgradeGate, isAgentUpgradeRequestExpired, planAgentUpgradeWaves } from "../agentUpgradeRollout";
import { AGENT_ASSET_NAMES, AGENT_OPTIONAL_ASSET_NAMES, AGENT_RELEASE_CHECKSUM_ASSET, agentHeartbeatBodySchema, missingRequiredChecksumEntries, parseAgentBody, parseReleaseSha256SumsAssetNames, resolveRequiredReleaseAssets } from "../agentRoutes";
import { assertAgentReleaseAssetsReady } from "../routers/hosts";
import { GOST_MUX_KEEPALIVE_METADATA, gostExitSelector, renderRealmTunnelExitToml } from "../forwardProtocols";
import { parseEnvInt } from "../env";
import { getCurrentRequestId, resolveRequestId, runWithRequestContext } from "../backendListener";
import { renderPrometheusMetrics } from "../index";

const vector = JSON.parse(fs.readFileSync(path.join(path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", ".."), "shared", "testdata", "agent_wire_contract.json"), "utf8"));

test("cross-language wire contract: TS matches shared TS<->Go crypto & envelope vectors", () => {
  assert.equal(agentTokenFingerprint(vector.token), vector.fingerprint);
  assert.equal(signAgentAuthProof({ token: vector.token, method: vector.method, path: vector.path, bodyText: vector.body, ts: vector.ts, nonce: vector.nonce }), vector.v1Sig);
  assert.equal(signAgentChallengeAuthProof({ token: vector.token, method: vector.method, path: vector.path, bodyText: vector.body, challenge: vector.challenge, nonce: vector.nonce }), vector.v2Sig);
  const v1 = parseAgentAuthProof(vector.v1Header), v2 = parseAgentAuthProof(vector.v2Header);
  assert.ok(v1 && v1.version === "v1" && v1.fingerprint === vector.fingerprint && v1.sig === vector.v1Sig);
  assert.ok(v2 && v2.version === "v2" && v2.fingerprint === vector.fingerprint && v2.sig === vector.v2Sig);
  assert.deepEqual(decryptPayload(vector.envelope, vector.token, { validateTimestamp: false, rememberReplay: false }), JSON.parse(vector.body));
});

test("cross-language contract: buildPortForwardSpec defaults proxyProtocolVersion to 1 (matching Drizzle, Go, Rust)", () => {
  assert.equal(buildPortForwardSpec({ ruleId: 1, tool: "realm", listenPort: 8080, targetHost: "1.1.1.1", targetPort: 443 }).proxyProtocolVersion, 1);
  assert.equal(buildPortForwardSpec({ ruleId: 2, tool: "gost", listenPort: 8081, targetHost: "1.1.1.1", targetPort: 443, proxyProtocolVersion: 2 }).proxyProtocolVersion, 2);
  const jfDefault = buildPortForwardSpec({ ruleId: 87, tool: "justforward", listenPort: 24442, targetHost: "10.88.0.2", targetPort: 34442 });
  assert.equal(jfDefault.tool, "justforward"); assert.equal(jfDefault.justforwardTcpMode, "sockmap"); assert.equal(countingRuleModeForForwardType("justforward"), "none");
  const jfSample = buildPortForwardSpec(vector.justforwardSpecSample);
  assert.equal(jfSample.tool, "justforward"); assert.equal(jfSample.justforwardTcpMode, "tc_l4"); assert.equal(jfSample.interfaceName, "eth1"); assert.equal(jfSample.rateLimitMbps, 100);
});

test("golden config snapshots: Realm exit TOML & GOST exit selector", () => {
  const toml = renderRealmTunnelExitToml([
    { listenPort: 20443, remoteAddr: "127.0.0.1:443", listenTransport: "tls;servername=edge.example.com", useUdp: false, acceptProxy: true, sendProxy: true, sendProxyVersion: 2 },
    { listenPort: 20444, remoteAddr: "127.0.0.1:444", listenTransport: "ws;host=edge.example.com;path=/ws", useUdp: true, extraRemotes: ["127.0.0.1:445"] },
  ]);
  assert.equal(toml, `[log]\nlevel = "warn"\n\n[network]\nno_tcp = false\nuse_udp = false\nipv6_only = false\ntcp_timeout = 10\nudp_timeout = 60\ntcp_keepalive = 30\ntcp_keepalive_probe = 5\n\n[[endpoints]]\nid = "jf-exit-20443"\nlisten = "[::0]:20443"\nremote = "127.0.0.1:443"\nnetwork = { use_udp = false, accept_proxy = true, accept_proxy_timeout = 5, send_proxy = true, send_proxy_version = 2 }\nlisten_transport = "tls;servername=edge.example.com"\n\n[[endpoints]]\nid = "jf-exit-20444"\nlisten = "[::0]:20444"\nremote = "127.0.0.1:444"\nnetwork = { use_udp = true, failover = true }\nextra_remotes = ["127.0.0.1:445"]\nbalance = "roundrobin: 1, 1"\nlisten_transport = "ws;host=edge.example.com;path=/ws"\n`);
  assert.equal(GOST_MUX_KEEPALIVE_METADATA["mux.version"], 2); assert.ok(Number(GOST_MUX_KEEPALIVE_METADATA["mux.maxReceiveBuffer"]) >= 16_777_216 && Number(GOST_MUX_KEEPALIVE_METADATA["mux.maxStreamBuffer"]) >= 1_048_576);
  assert.deepEqual(gostExitSelector("fallback"), { strategy: "fifo", maxFails: 2, failTimeout: "5s" });
  assert.deepEqual(gostExitSelector("round_robin"), { strategy: "round", maxFails: 3, failTimeout: "15s" });
  assert.deepEqual(gostExitSelector("ip_hash"), { strategy: "hash", maxFails: 3, failTimeout: "15s" });
});

test("canary upgrade wave planning & failure gate", () => {
  const plan = planAgentUpgradeWaves([1, 2, 3, 4, 5, 6, 7].map((id) => ({ id })), 1_000_000, 5, 15_000);
  assert.equal(plan[0].isCanary, true); assert.equal(plan[0].wave, 0); assert.equal(plan[0].delayMs, 0);
  assert.equal(plan[1].isCanary, false); assert.equal(plan[1].wave, 1); assert.equal(plan[1].delayMs, 15_000); assert.equal(plan[6].wave, 2); assert.equal(plan[6].delayMs, 30_000);
  for (const [hosts, expCount, ok, status] of [
    [[{ id: 1, isOnline: false, agentVersion: "0.0.7" }], undefined, false, "failed"], [[{ id: 1, isOnline: true, agentVersion: "0.0.7", agentUpgradeRequested: true }], undefined, false, "pending"],
    [[{ id: 1, isOnline: true, agentVersion: "0.0.7", agentUpgradeRequested: false }], undefined, false, "failed"], [[{ id: 1, isOnline: false, agentVersion: "0.0.8" }], undefined, false, "failed"],
    [[], 1, false, "failed"], [[{ id: 1, isOnline: true, agentVersion: "0.0.8" }], undefined, true, "ready"], [[{ id: 1, isOnline: true, agentVersion: "0.0.9" }], undefined, true, "ready"],
  ] as const) { const v = evaluateCanaryUpgradeGate(hosts as any, "0.0.8", expCount); assert.equal(v.ok, ok); assert.equal(v.status, status); }
  const now = 1_750_000_000_000;
  assert.equal(isAgentUpgradeRequestExpired(new Date(now - AGENT_UPGRADE_REQUEST_TTL_MS + 1_000), now), false); assert.equal(isAgentUpgradeRequestExpired(new Date(now - AGENT_UPGRADE_REQUEST_TTL_MS), now), true);
  assert.equal(isAgentUpgradeRequestExpired(Math.floor((now - AGENT_UPGRADE_REQUEST_TTL_MS - 5_000) / 1000), now), true); assert.equal(isAgentUpgradeRequestExpired(null, now), false);
});

test("release assets readiness aligns with SHA256SUMS for modern and legacy releases", async () => {
  const hash = "a".repeat(64), legacySums = AGENT_ASSET_NAMES.map((n) => `${hash}  ${n}`).join("\n") + "\n", modernSums = [...AGENT_ASSET_NAMES, ...AGENT_OPTIONAL_ASSET_NAMES].map((n) => `${hash}  ${n}`).join("\n") + "\n";
  assert.deepEqual(parseReleaseSha256SumsAssetNames(legacySums), [...AGENT_ASSET_NAMES]); assert.deepEqual(missingRequiredChecksumEntries(modernSums), []);
  assert.deepEqual(missingRequiredChecksumEntries(`${hash}  justforward-agent-linux-amd64\n`), ["justforward-agent-linux-arm64"]);
  assert.equal(resolveRequiredReleaseAssets(legacySums).includes("justforward-dataplane-linux-amd64"), false);
  assert.ok(resolveRequiredReleaseAssets(modernSums).includes("justforward-dataplane-linux-amd64") && resolveRequiredReleaseAssets(modernSums).includes("justforward-dataplane-linux-arm64"));
  const mkApiFetch = (tag: string, assets: readonly string[], sums: string): typeof fetch => (async (input: string | URL | Request) => {
    const u = String(input);
    if (u.includes(`/releases/tags/v${tag}`)) return new Response(JSON.stringify({ draft: false, assets: assets.map((name) => ({ name, state: "uploaded", size: 1024, browser_download_url: `https://github.com/retvyn/JustForward/releases/download/v0.1.0/${name}` })) }), { status: 200 });
    return u.includes("/SHA256SUMS") ? new Response(sums, { status: 200 }) : new Response("", { status: 404 });
  }) as typeof fetch;
  const noAccel = { enabled: false, url: "" };
  await assertAgentReleaseAssetsReady("0.1.0", "0.1.0", { accelerator: noAccel, fetchImpl: mkApiFetch("0.1.0", [...AGENT_ASSET_NAMES, ...AGENT_OPTIONAL_ASSET_NAMES, AGENT_RELEASE_CHECKSUM_ASSET], modernSums) });
  await assert.rejects(() => assertAgentReleaseAssetsReady("0.1.0", "0.1.0", { accelerator: noAccel, fetchImpl: mkApiFetch("0.1.0", [...AGENT_ASSET_NAMES, "justforward-dataplane-linux-amd64", AGENT_RELEASE_CHECKSUM_ASSET], modernSums) }), /justforward-dataplane-linux-arm64/);
  await assertAgentReleaseAssetsReady("0.0.5", "0.0.5", { accelerator: noAccel, fetchImpl: mkApiFetch("0.0.5", [...AGENT_ASSET_NAMES, AGENT_RELEASE_CHECKSUM_ASSET], legacySums) });
  await assert.rejects(() => assertAgentReleaseAssetsReady("0.1.0", "0.1.0", { accelerator: noAccel, fetchImpl: (async (i: string | URL | Request) => { const u = String(i); return u.includes("api.github.com") ? new Response("rate limited", { status: 403 }) : u.includes("/SHA256SUMS") ? new Response(modernSums, { status: 200 }) : new Response("", { status: u.includes("/justforward-dataplane-linux-amd64") ? 404 : 200 }); }) as typeof fetch }), /justforward-dataplane-linux-amd64/);
  const seenUrls: string[] = []; let rangeGets = 0;
  await assertAgentReleaseAssetsReady("0.1.0", "0.1.0", {
    accelerator: { enabled: true, url: "https://mirror.example.com" },
    fetchImpl: (async (input: string | URL | Request, init?: RequestInit) => {
      const u = String(input); seenUrls.push(u);
      if (u.includes("api.github.com")) return new Response("blocked", { status: 403 });
      if (u.startsWith("https://mirror.example.com/https://github.com/")) {
        assert.equal(u.includes("?_="), false, `accelerated release URL must not append cache-busting query string: ${u}`);
        if (u.endsWith("/SHA256SUMS")) return new Response(modernSums, { status: 200 });
        if ((init?.method || "GET") === "HEAD") return new Response("head forbidden", { status: 403 });
        if (new Headers(init?.headers).get("range") === "bytes=0-0") { rangeGets++; return new Response("x", { status: 206 }); }
      }
      return new Response("", { status: 404 });
    }) as typeof fetch,
  });
  assert.ok(rangeGets >= 8 && seenUrls.includes("https://mirror.example.com/https://github.com/retvyn/JustForward/releases/download/v0.1.0/SHA256SUMS"));
});

test("runtime boundary hardening: Zod env ports, Express agent payload schemas, request-ID ALS & Prometheus metrics", () => {
  assert.equal(parseEnvInt(["PORT"], 54321, 1, 65535, { PORT: "not-a-port" }), 54321); assert.equal(parseEnvInt(["PORT"], 54321, 1, 65535, { PORT: "99999" }), 54321); assert.equal(parseEnvInt(["PORT"], 54321, 1, 65535, { PORT: "8443" }), 8443);
  assert.equal(parseAgentBody(agentHeartbeatBodySchema, "raw-string").ok, false);
  assert.equal(parseAgentBody(agentHeartbeatBodySchema, { version: "0.0.8", dnsChanged: ["a.example.com"], extraFutureField: 1 }).ok, true);
  assert.equal(parseAgentBody(agentHeartbeatBodySchema, { version: "0.0.8", os: null, dnsChanged: [{ host: "edge.example.com", scope: "rule", refId: 42, old: ["1.1.1.1"], new: ["2.2.2.2"] }], panelUrlMigrationResult: { rolloutId: "r-1", status: "failed", error: "x".repeat(4000) } }).ok, true);
  assert.equal(resolveRequestId("req-abc_123.4"), "req-abc_123.4"); assert.notEqual(resolveRequestId("bad\r\nid"), "bad\r\nid");
  assert.equal(runWithRequestContext("trace-req-42", () => getCurrentRequestId()), "trace-req-42");
  const prom = renderPrometheusMetrics();
  assert.ok(prom.includes("justforward_process_rss_bytes ") && prom.includes("justforward_database_healthy ") && prom.includes("justforward_heartbeat_fastpath_hits_total "));
});
