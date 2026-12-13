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
import { buildPortForwardSpec } from "../agentActionCommands";
import { evaluateCanaryUpgradeGate, planAgentUpgradeWaves } from "../agentUpgradeRollout";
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
  assert.equal(evaluateCanaryUpgradeGate([{ id: 1, isOnline: false, agentVersion: "0.0.7" }], "0.0.8").ok, false);
  // Canary online or already upgraded allows rollout to continue
  assert.equal(evaluateCanaryUpgradeGate([{ id: 1, isOnline: true, agentVersion: "0.0.7" }], "0.0.8").ok, true);
  assert.equal(evaluateCanaryUpgradeGate([{ id: 1, isOnline: false, agentVersion: "0.0.8" }], "0.0.8").ok, true);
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
