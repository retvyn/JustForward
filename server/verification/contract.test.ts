import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  agentTokenFingerprint,
  decryptPayload,
  parseAgentAuthProof,
  signAgentAuthProof,
  signAgentChallengeAuthProof,
} from "../agentCrypto";
import { buildPortForwardSpec, countingRuleModeForForwardType } from "../agentActionCommands";
import {
  AGENT_UPGRADE_REQUEST_TTL_MS,
  evaluateCanaryUpgradeGate,
  isAgentUpgradeRequestExpired,
  planAgentUpgradeWaves,
} from "../agentUpgradeRollout";
import {
  AGENT_ASSET_NAMES,
  AGENT_OPTIONAL_ASSET_NAMES,
  AGENT_RELEASE_CHECKSUM_ASSET,
  missingRequiredChecksumEntries,
  parseReleaseSha256SumsAssetNames,
  resolveRequiredReleaseAssets,
} from "../agentAssets";
import { assertAgentReleaseAssetsReady } from "../routers/hosts";
import { renderRealmTunnelExitToml } from "../realmTunnelProtocol";
import { GOST_MUX_KEEPALIVE_METADATA } from "../gostTunnelProtocol";
import { gostExitSelector } from "../tunnelExitStrategy";
import { parseEnvInt } from "../env";
import { agentHeartbeatBodySchema, parseAgentBody } from "../agentSchemas";
import { getCurrentRequestId, resolveRequestId, runWithRequestContext } from "../requestContext";
import { renderPrometheusMetrics } from "../prometheusMetrics";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const vectorPath = path.join(rootDir, "shared", "testdata", "agent_wire_contract.json");
const vector = JSON.parse(fs.readFileSync(vectorPath, "utf8"));

test("cross-language wire contract: TS matches shared TS<->Go crypto & envelope vectors", () => {
  assert.equal(agentTokenFingerprint(vector.token), vector.fingerprint);

  const v1Sig = signAgentAuthProof({
    token: vector.token,
    method: vector.method,
    path: vector.path,
    bodyText: vector.body,
    ts: vector.ts,
    nonce: vector.nonce,
  });
  assert.equal(v1Sig, vector.v1Sig);

  const v2Sig = signAgentChallengeAuthProof({
    token: vector.token,
    method: vector.method,
    path: vector.path,
    bodyText: vector.body,
    challenge: vector.challenge,
    nonce: vector.nonce,
  });
  assert.equal(v2Sig, vector.v2Sig);

  const parsedV1 = parseAgentAuthProof(vector.v1Header);
  assert.ok(parsedV1 && parsedV1.version === "v1" && parsedV1.fingerprint === vector.fingerprint && parsedV1.sig === vector.v1Sig);
  const parsedV2 = parseAgentAuthProof(vector.v2Header);
  assert.ok(parsedV2 && parsedV2.version === "v2" && parsedV2.fingerprint === vector.fingerprint && parsedV2.sig === vector.v2Sig);

  const decoded = decryptPayload(vector.envelope, vector.token, { validateTimestamp: false, rememberReplay: false });
  assert.deepEqual(decoded, JSON.parse(vector.body));
});

test("cross-language contract: buildPortForwardSpec defaults proxyProtocolVersion to 1 (matching Drizzle, Go, Rust)", () => {
  const defaulted = buildPortForwardSpec({ ruleId: 1, tool: "realm", listenPort: 8080, targetHost: "1.1.1.1", targetPort: 443 });
  assert.equal(defaulted.proxyProtocolVersion, 1);
  const explicitV2 = buildPortForwardSpec({ ruleId: 2, tool: "gost", listenPort: 8081, targetHost: "1.1.1.1", targetPort: 443, proxyProtocolVersion: 2 });
  assert.equal(explicitV2.proxyProtocolVersion, 2);
  const jfDefault = buildPortForwardSpec({ ruleId: 87, tool: "justforward", listenPort: 24442, targetHost: "10.88.0.2", targetPort: 34442 });
  assert.equal(jfDefault.tool, "justforward");
  assert.equal(jfDefault.justforwardTcpMode, "sockmap");
  assert.equal(countingRuleModeForForwardType("justforward"), "none");
  const jfSample = buildPortForwardSpec(vector.justforwardSpecSample);
  assert.equal(jfSample.tool, "justforward");
  assert.equal(jfSample.justforwardTcpMode, "tc_l4");
  assert.equal(jfSample.interfaceName, "eth1");
  assert.equal(jfSample.rateLimitMbps, 100);
});

test("golden config snapshots: Realm exit TOML & GOST exit selector", () => {
  const toml = renderRealmTunnelExitToml([
    { listenPort: 20443, remoteAddr: "127.0.0.1:443", listenTransport: "tls;servername=edge.example.com", useUdp: false, acceptProxy: true, sendProxy: true, sendProxyVersion: 2 },
    { listenPort: 20444, remoteAddr: "127.0.0.1:444", listenTransport: "ws;host=edge.example.com;path=/ws", useUdp: true, extraRemotes: ["127.0.0.1:445"] },
  ]);
  const expectedToml = [
    "[log]",
    'level = "warn"',
    "",
    "[network]",
    "no_tcp = false",
    "use_udp = false",
    "ipv6_only = false",
    "tcp_timeout = 10",
    "udp_timeout = 60",
    "tcp_keepalive = 30",
    "tcp_keepalive_probe = 5",
    "",
    "[[endpoints]]",
    'id = "jf-exit-20443"',
    'listen = "[::0]:20443"',
    'remote = "127.0.0.1:443"',
    "network = { use_udp = false, accept_proxy = true, accept_proxy_timeout = 5, send_proxy = true, send_proxy_version = 2 }",
    'listen_transport = "tls;servername=edge.example.com"',
    "",
    "[[endpoints]]",
    'id = "jf-exit-20444"',
    'listen = "[::0]:20444"',
    'remote = "127.0.0.1:444"',
    "network = { use_udp = true, failover = true }",
    'extra_remotes = ["127.0.0.1:445"]',
    'balance = "roundrobin: 1, 1"',
    'listen_transport = "ws;host=edge.example.com;path=/ws"',
    "",
  ].join("\n");
  assert.equal(toml, expectedToml);

  // GOST mux metadata must use SMUX v2 per-stream flow control to prevent head-of-line session freezes.
  assert.equal(GOST_MUX_KEEPALIVE_METADATA["mux.version"], 2);
  assert.ok(Number(GOST_MUX_KEEPALIVE_METADATA["mux.maxReceiveBuffer"]) >= 16_777_216);
  assert.ok(Number(GOST_MUX_KEEPALIVE_METADATA["mux.maxStreamBuffer"]) >= 1_048_576);

  assert.deepEqual(gostExitSelector("fallback"), { strategy: "fifo", maxFails: 2, failTimeout: "5s" });
  assert.deepEqual(gostExitSelector("round_robin"), { strategy: "round", maxFails: 3, failTimeout: "15s" });
  assert.deepEqual(gostExitSelector("ip_hash"), { strategy: "hash", maxFails: 3, failTimeout: "15s" });
});

test("canary upgrade wave planning & failure gate", () => {
  const hosts = [{ id: 1 }, { id: 2 }, { id: 3 }, { id: 4 }, { id: 5 }, { id: 6 }, { id: 7 }];
  const plan = planAgentUpgradeWaves(hosts, 1_000_000, 5, 15_000);
  assert.equal(plan[0].isCanary, true);
  assert.equal(plan[0].wave, 0);
  assert.equal(plan[0].delayMs, 0);
  assert.equal(plan[1].isCanary, false);
  assert.equal(plan[1].wave, 1);
  assert.equal(plan[1].delayMs, 15_000);
  assert.equal(plan[6].wave, 2);
  assert.equal(plan[6].delayMs, 30_000);

  // Canary offline without reaching target halts remaining waves
  const offlineOld = evaluateCanaryUpgradeGate([{ id: 1, isOnline: false, agentVersion: "0.0.7" }], "0.0.8");
  assert.equal(offlineOld.ok, false);
  assert.equal(offlineOld.status, "failed");

  // Canary still online on old version MUST NOT fail open (stays pending until verified on target version)
  const onlineOld = evaluateCanaryUpgradeGate([{ id: 1, isOnline: true, agentVersion: "0.0.7", agentUpgradeRequested: true }], "0.0.8");
  assert.equal(onlineOld.ok, false);
  assert.equal(onlineOld.status, "pending");

  // Canary online on old version whose upgrade request was cleared halts rollout
  const clearedOld = evaluateCanaryUpgradeGate([{ id: 1, isOnline: true, agentVersion: "0.0.7", agentUpgradeRequested: false }], "0.0.8");
  assert.equal(clearedOld.ok, false);
  assert.equal(clearedOld.status, "failed");

  // Canary offline even after reaching target version MUST halt (matches AtomicUpgradeRollout.tla)
  const offlineNew = evaluateCanaryUpgradeGate([{ id: 1, isOnline: false, agentVersion: "0.0.8" }], "0.0.8");
  assert.equal(offlineNew.ok, false);
  assert.equal(offlineNew.status, "failed");

  // Missing expected canary halts rollout
  const missingCanary = evaluateCanaryUpgradeGate([], "0.0.8", 1);
  assert.equal(missingCanary.ok, false);
  assert.equal(missingCanary.status, "failed");

  // ONLY online AND on target (or newer) version allows post-canary waves to proceed
  const healthyNew = evaluateCanaryUpgradeGate([{ id: 1, isOnline: true, agentVersion: "0.0.8" }], "0.0.8");
  assert.equal(healthyNew.ok, true);
  assert.equal(healthyNew.status, "ready");
  const healthyNewer = evaluateCanaryUpgradeGate([{ id: 1, isOnline: true, agentVersion: "0.0.9" }], "0.0.8");
  assert.equal(healthyNewer.ok, true);
  assert.equal(healthyNewer.status, "ready");

  // Upgrade request TTL expiry boundary check
  const now = 1_750_000_000_000;
  assert.equal(isAgentUpgradeRequestExpired(new Date(now - AGENT_UPGRADE_REQUEST_TTL_MS + 1_000), now), false);
  assert.equal(isAgentUpgradeRequestExpired(new Date(now - AGENT_UPGRADE_REQUEST_TTL_MS), now), true);
  assert.equal(isAgentUpgradeRequestExpired(Math.floor((now - AGENT_UPGRADE_REQUEST_TTL_MS - 5_000) / 1000), now), true);
  assert.equal(isAgentUpgradeRequestExpired(null, now), false);
});

test("release assets readiness aligns with SHA256SUMS for modern and legacy releases", async () => {
  const hash = "a".repeat(64);
  const legacySums = AGENT_ASSET_NAMES.map((name) => `${hash}  ${name}`).join("\n") + "\n";
  const modernSums = [...AGENT_ASSET_NAMES, ...AGENT_OPTIONAL_ASSET_NAMES].map((name) => `${hash}  ${name}`).join("\n") + "\n";

  assert.deepEqual(parseReleaseSha256SumsAssetNames(legacySums), [...AGENT_ASSET_NAMES]);
  assert.deepEqual(missingRequiredChecksumEntries(modernSums), []);
  assert.deepEqual(missingRequiredChecksumEntries(`${hash}  justforward-agent-linux-amd64\n`), ["justforward-agent-linux-arm64"]);
  assert.equal(resolveRequiredReleaseAssets(legacySums).includes("justforward-dataplane-linux-amd64"), false);
  assert.equal(resolveRequiredReleaseAssets(modernSums).includes("justforward-dataplane-linux-amd64"), true);
  assert.equal(resolveRequiredReleaseAssets(modernSums).includes("justforward-dataplane-linux-arm64"), true);

  const mkAssets = (names: readonly string[]) =>
    names.map((name) => ({
      name,
      state: "uploaded",
      size: 1024,
      browser_download_url: `https://github.com/retvyn/JustForward/releases/download/v0.1.0/${name}`,
    }));

  // 1. Modern release with all 8 binaries + SHA256SUMS passes
  await assertAgentReleaseAssetsReady("0.1.0", "0.1.0", {
    accelerator: { enabled: false, url: "" },
    fetchImpl: (async (input: string | URL | Request) => {
      const url = String(input);
      if (url.includes("/releases/tags/v0.1.0")) {
        return new Response(JSON.stringify({ draft: false, assets: mkAssets([...AGENT_ASSET_NAMES, ...AGENT_OPTIONAL_ASSET_NAMES, AGENT_RELEASE_CHECKSUM_ASSET]) }), { status: 200 });
      }
      if (url.includes("/SHA256SUMS")) return new Response(modernSums, { status: 200 });
      return new Response("", { status: 404 });
    }) as typeof fetch,
  });

  // 2. Modern release where SHA256SUMS lists dataplane but arm64 dataplane asset is missing MUST fail
  await assert.rejects(
    () =>
      assertAgentReleaseAssetsReady("0.1.0", "0.1.0", {
        accelerator: { enabled: false, url: "" },
        fetchImpl: (async (input: string | URL | Request) => {
          const url = String(input);
          if (url.includes("/releases/tags/v0.1.0")) {
            return new Response(
              JSON.stringify({
                draft: false,
                assets: mkAssets([...AGENT_ASSET_NAMES, "justforward-dataplane-linux-amd64", AGENT_RELEASE_CHECKSUM_ASSET]),
              }),
              { status: 200 },
            );
          }
          if (url.includes("/SHA256SUMS")) return new Response(modernSums, { status: 200 });
          return new Response("", { status: 404 });
        }) as typeof fetch,
      }),
    /justforward-dataplane-linux-arm64/,
  );

  // 3. Legacy release lacking dataplane binaries AND lacking dataplane entries in SHA256SUMS MUST pass
  await assertAgentReleaseAssetsReady("0.0.5", "0.0.5", {
    accelerator: { enabled: false, url: "" },
    fetchImpl: (async (input: string | URL | Request) => {
      const url = String(input);
      if (url.includes("/releases/tags/v0.0.5")) {
        return new Response(JSON.stringify({ draft: false, assets: mkAssets([...AGENT_ASSET_NAMES, AGENT_RELEASE_CHECKSUM_ASSET]) }), { status: 200 });
      }
      if (url.includes("/SHA256SUMS")) return new Response(legacySums, { status: 200 });
      return new Response("", { status: 404 });
    }) as typeof fetch,
  });

  // 4. GitHub API rate-limit fallback verifies SHA256SUMS-declared dataplane assets via direct URLs
  await assert.rejects(
    () =>
      assertAgentReleaseAssetsReady("0.1.0", "0.1.0", {
        accelerator: { enabled: false, url: "" },
        fetchImpl: (async (input: string | URL | Request) => {
          const url = String(input);
          if (url.includes("api.github.com")) return new Response("rate limited", { status: 403 });
          if (url.includes("/SHA256SUMS")) return new Response(modernSums, { status: 200 });
          if (url.includes("/justforward-dataplane-linux-amd64")) return new Response("", { status: 404 });
          return new Response("", { status: 200 });
        }) as typeof fetch,
      }),
    /justforward-dataplane-linux-amd64/,
  );

  // 5. Accelerator fallback must NOT append ?_= query strings to /releases/download/ URLs and must fall back from HEAD 403 to GET Range.
  const seenUrls: string[] = [];
  let rangeGets = 0;
  await assertAgentReleaseAssetsReady("0.1.0", "0.1.0", {
    accelerator: { enabled: true, url: "https://mirror.example.com" },
    fetchImpl: (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      seenUrls.push(url);
      if (url.includes("api.github.com")) return new Response("blocked", { status: 403 });
      if (url.startsWith("https://mirror.example.com/https://github.com/")) {
        assert.equal(url.includes("?_="), false, `accelerated release URL must not append cache-busting query string: ${url}`);
        if (url.endsWith("/SHA256SUMS")) return new Response(modernSums, { status: 200 });
        if ((init?.method || "GET") === "HEAD") return new Response("head forbidden", { status: 403 });
        const hdrs = new Headers(init?.headers);
        if (hdrs.get("range") === "bytes=0-0") {
          rangeGets += 1;
          return new Response("x", { status: 206 });
        }
      }
      return new Response("", { status: 404 });
    }) as typeof fetch,
  });
  assert.ok(rangeGets >= 8, `expected Range GET fallback for all 8 assets when mirror rejects HEAD with 403, got ${rangeGets}`);
  assert.ok(seenUrls.some((u) => u === "https://mirror.example.com/https://github.com/retvyn/JustForward/releases/download/v0.1.0/SHA256SUMS"));
});

test("runtime boundary hardening: Zod env ports, Express agent payload schemas, request-ID ALS & Prometheus metrics", () => {
  // Invalid PORT/MYSQL_PORT never become NaN
  assert.equal(parseEnvInt(["PORT"], 54321, 1, 65535, { PORT: "not-a-port" }), 54321);
  assert.equal(parseEnvInt(["PORT"], 54321, 1, 65535, { PORT: "99999" }), 54321);
  assert.equal(parseEnvInt(["PORT"], 54321, 1, 65535, { PORT: "8443" }), 8443);

  // Express agent payload validation rejects non-object while accepting both legacy string dnsChanged
  // and Go Agent []dnsChangeReport objects + nullable optional fields (P0 heartbeat contract).
  assert.equal(parseAgentBody(agentHeartbeatBodySchema, "raw-string").ok, false);
  assert.equal(parseAgentBody(agentHeartbeatBodySchema, { version: "0.0.8", dnsChanged: ["a.example.com"], extraFutureField: 1 }).ok, true);
  assert.equal(
    parseAgentBody(agentHeartbeatBodySchema, {
      version: "0.0.8",
      os: null,
      dnsChanged: [{ host: "edge.example.com", scope: "rule", refId: 42, old: ["1.1.1.1"], new: ["2.2.2.2"] }],
      panelUrlMigrationResult: { rolloutId: "r-1", status: "failed", error: "x".repeat(4000) },
    }).ok,
    true,
  );

  // Request-ID validation & AsyncLocalStorage propagation
  assert.equal(resolveRequestId("req-abc_123.4"), "req-abc_123.4");
  assert.notEqual(resolveRequestId("bad\r\nid"), "bad\r\nid");
  const seen = runWithRequestContext("trace-req-42", () => getCurrentRequestId());
  assert.equal(seen, "trace-req-42");

  // Prometheus text exposition contains expected metrics
  const prom = renderPrometheusMetrics();
  assert.ok(prom.includes("justforward_process_rss_bytes "));
  assert.ok(prom.includes("justforward_database_healthy "));
  assert.ok(prom.includes("justforward_heartbeat_fastpath_hits_total "));
});
