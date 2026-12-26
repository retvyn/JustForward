/** Isolated benchmark server. Only local summary refresh runs; no bots, outbound probes, or real Agents. */
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { AsyncLocalStorage } from "node:async_hooks";
import { monitorEventLoopDelay, performance } from "node:perf_hooks";
import inspector from "node:inspector";
import express from "express";
import { createExpressMiddleware } from "@trpc/server/adapters/express";

const directory = process.env.JUSTFORWARD_BENCH_DIR!;
if (!directory || !process.send || process.env.JUSTFORWARD_DEV_PANEL !== "0"
  || path.dirname(path.resolve(directory)).toLowerCase() !== path.resolve(os.tmpdir()).toLowerCase()
  || !path.basename(directory).startsWith("justforward-load-test-")
  || path.resolve(process.env.SQLITE_PATH!) !== path.join(directory, "fixture.db")) {
  throw new Error("Benchmark must be launched by scripts/load-test.mjs with an isolated database");
}
globalThis.fetch = (async () => { throw new Error("Outbound fetch disabled in benchmark"); }) as typeof fetch;

const mode = process.env.JUSTFORWARD_BENCH_MODE || "panel", now = Math.floor(Date.now() / 1000);
const userCount = Number(process.env.JUSTFORWARD_BENCH_USERS || 500), hostCount = Number(process.env.JUSTFORWARD_BENCH_HOSTS || 50);
const rulesPerUnit = Number(process.env.JUSTFORWARD_BENCH_RULES_PER_UNIT || 20), serviceCount = mode === "agent" ? Number(process.env.JUSTFORWARD_BENCH_SERVICES || 5) : 0;

const [{ connectDatabase, closeDatabase, withSqliteExclusive }, { ensureDatabaseSchema }, { appRouter }, { createContext }, { parseCookiesMiddleware },
  { signHs256Jwt }, { registerAgentHeartbeatRoute }, { registerAgentReportRoutes }, { agentEncryptionMiddleware }, { ENV }, { AGENT_VERSION }] = await Promise.all([
  import("../../server/dbRuntime"), import("../../server/dbSchema"), import("../../server/routers"), import("../../server/_core/context"),
  import("../../server/_core/cookies"), import("../../server/session"), import("../../server/agentHeartbeatRoute"), import("../../server/agentReportRoutes"),
  import("../../server/agentEncryptionMiddleware"), import("../../server/env"), import("../../shared/versions"),
]);

await connectDatabase({ type: "sqlite", sqlite: { path: process.env.SQLITE_PATH! } });
await ensureDatabaseSchema();
const tokens: string[] = [];

await withSqliteExclusive((sqlite) => {
  const prep = (t: string, cols: string) => { const cs = cols.split(","); return sqlite.prepare(`INSERT INTO "${t}" (${cs.map((c) => `"${c}"`).join(",")}) VALUES (${cs.map(() => "?").join(",")})`); };
  const [insUser, insSession, insHost, insPerm, insRule, insTraffic, insBucket, insCounter, insUserCounter, insSvc, insMetric] = [
    ["users", "id,username,password,name,role,canAddRules,manualCanAddRules,balanceCents,browserSessionToken"],
    ["auth_sessions", "sid,userId,kind,expiresAt,lastSeenAt"],
    ["hosts", "id,name,ip,ipv4,userId,isOnline,lastHeartbeat,geoCountryCode,geoUpdatedAt,agentToken,agentVersion,hostStatusNotifyEnabled"],
    ["user_host_permissions", "userId,hostId"],
    ["forward_rules", "id,hostId,userId,name,forwardType,protocol,sourcePort,targetIp,targetPort,isEnabled,isRunning"],
    ["traffic_stats", "ruleId,hostId,bytesIn,bytesOut,recordedAt"],
    ["traffic_stat_buckets", "bucketStart,bucketMinutes,ruleId,hostId,userId,bytesIn,bytesOut"],
    ["forward_rule_traffic_counters", "ruleId,hostId,userId,bytesIn,bytesOut"],
    ["user_traffic_counters", "userId,bytesIn,bytesOut"],
    ["host_probe_services", "id,name,method,targetIp,targetPort,targetUrl,timeoutSeconds,expectedStatus,hostScope,hostIds,excludeHostIds,intervalSeconds,isEnabled,userId"],
    ["host_metrics", "hostId,cpuUsage,memoryUsage,memoryUsed,networkIn,networkOut,recordedAt"],
  ].map(([t, c]) => prep(t, c));
  const seedHist = (id: number, h: number, u: number, hours: number) => {
    insCounter.run(id, h, u, 1200000, 2400000);
    for (let hr = 0; hr < hours; hr++) { const at = Math.floor(now / 3600) * 3600 - hr * 3600; insTraffic.run(id, h, 50000, 100000, at); insBucket.run(at, 30, id, h, u, 50000, 100000); }
  };
  sqlite.transaction(() => {
    for (let h = 1; h <= hostCount; h++) {
      const ip = `192.0.${Math.floor(h / 250) + 2}.${(h % 250) + 1}`;
      insHost.run(h, `Bench host ${h}`, ip, ip, 1, mode === "agent" ? 1 : 0, now, "ZZ", now, `benchmark-agent-${h}`, AGENT_VERSION, 0);
      if (mode === "agent") for (let m = 0; m < 20; m++) insMetric.run(h, 10, 25, 536870912, m * 1e6, m * 2e6, now - m * 60);
    }
    for (let u = 1; u <= userCount + 1; u++) {
      const sid = `benchmark-session-${u}`;
      insUser.run(u, `bench-${u}@example.invalid`, "not-a-login-password", `Bench user ${u}`, u === 1 ? "admin" : "user", 1, 1, 10000, JSON.stringify({ sid, activeAt: Date.now() }));
      insSession.run(sid, u, "browser", now + 86400, now);
      tokens.push(signHs256Jwt({ userId: u, sid, kind: "browser" }, ENV.cookieSecret, 86400));
    }
    if (mode === "agent") {
      for (let h = 1; h <= hostCount; h++) {
        const seen = new Set<number>();
        for (let i = 0; i < rulesPerUnit; i++) {
          const id = (h - 1) * rulesPerUnit + i + 1, u = 2 + (((h - 1) * rulesPerUnit + i) % userCount);
          if (!seen.has(u)) { seen.add(u); insPerm.run(u, h); }
          insRule.run(id, h, u, `Bench rule ${id}`, "realm", "tcp", 10000 + i, "198.51.100.10", 443, 1, 1); seedHist(id, h, u, 2);
        }
      }
      for (let s = 1; s <= serviceCount; s++) {
        const m = ["tcping", "ping", "url"][(s - 1) % 3];
        insSvc.run(s, `Bench ${m} ${s}`, m, "198.51.100.20", m === "tcping" ? 443 : null, m === "url" ? "https://198.51.100.20/health" : null, 5, 200, "all", "[]", "[]", 30, 1, 1);
      }
    } else {
      for (let u = 2; u <= userCount + 1; u++) {
        const h = ((u - 2) % hostCount) + 1; insPerm.run(u, h); insUserCounter.run(u, 24000000, 48000000);
        for (let r = 0; r < rulesPerUnit; r++) { const id = (u - 2) * rulesPerUnit + r + 1; insRule.run(id, h, u, `Bench rule ${id}`, "iptables", "tcp", 10000 + Math.floor((u - 2) / hostCount) * rulesPerUnit + r, "198.51.100.10", 443, 0, 0); seedHist(id, h, u, 24); }
      }
    }
  })();
  sqlite.exec("ANALYZE");
});

await (await import("../../server/repositories/settingsRepository")).setSettings({ trafficStatBucketsBackfilled: "v3", operationsSourceAnalytics: "false", telegramEnabled: "false", emailEnabled: "false" });
(await import("../../server/databaseHealthState")).databaseHealth.healthy();
const stopSummaries = (await import("../../server/dashboardSummaryRefresh")).startDashboardSummaryRefresh();
const { dashboardSummaries, operationsSummaries } = await import("../../server/backgroundSummaryCache");
const { displayQueries } = await import("../../server/displayQueryCache");

type SqlStat = { sql: string; calls: number; ms: number; maxMs: number; args: unknown[]; endpoints: Record<string, number> };
const requests = new AsyncLocalStorage<string>(), instrument = process.env.JUSTFORWARD_BENCH_SQL !== "0";
let sqlStats = new Map<string, SqlStat>(), originalPrepare: any;
await withSqliteExclusive((sqlite) => {
  originalPrepare = sqlite.prepare.bind(sqlite);
  sqlite.prepare = ((sql: string) => {
    const tPrep = performance.now(), stmt = originalPrepare(sql), prepMs = performance.now() - tPrep;
    for (const m of ["all", "get", "run"] as const) {
      const orig = stmt[m].bind(stmt);
      stmt[m] = (...args: unknown[]) => {
        if (!instrument) return orig(...args);
        const t0 = performance.now();
        try { return orig(...args); } finally {
          const ms = performance.now() - t0 + prepMs, key = sql.replace(/\s+/g, " ").trim(), ep = requests.getStore() || "background";
          const row = sqlStats.get(key) || { sql, calls: 0, ms: 0, maxMs: 0, args, endpoints: {} };
          row.calls++; row.ms += ms; row.maxMs = Math.max(row.maxMs, ms); row.endpoints[ep] = (row.endpoints[ep] || 0) + 1; sqlStats.set(key, row);
        }
      };
    }
    return stmt;
  }) as any;
});

const loop = monitorEventLoopDelay({ resolution: 10 }); loop.enable();
let cpuStart = process.cpuUsage(), wallStart = performance.now(), eluStart = performance.eventLoopUtilization(), peakRss = 0;
const rssSampler = setInterval(() => { peakRss = Math.max(peakRss, process.memoryUsage().rss); }, 100);
const profile = new inspector.Session(); profile.connect();
const post = (m: string) => new Promise<any>((res, rej) => profile.post(m as any, (e, r) => (e ? rej(e) : res(r))));

const snapshot = () => {
  const wallMs = performance.now() - wallStart, cpu = process.cpuUsage(cpuStart), mem = process.memoryUsage(), rows = [...sqlStats.values()].sort((a, b) => b.ms - a.ms);
  return {
    wallMs, cpuOneCorePercent: (cpu.user + cpu.system) / (wallMs * 10), rssMiB: mem.rss / 1048576, peakRssMiB: peakRss / 1048576, heapMiB: mem.heapUsed / 1048576,
    eventLoopUtilization: performance.eventLoopUtilization(eluStart).utilization, loopP95Ms: loop.percentile(95) / 1e6, loopP99Ms: loop.percentile(99) / 1e6, loopMaxMs: loop.max / 1e6,
    sqlCalls: rows.reduce((s, r) => s + r.calls, 0), sqlMs: rows.reduce((s, r) => s + r.ms, 0), sqlKeys: sqlStats.size,
    summaryCache: { dashboard: dashboardSummaries.size(), operations: operationsSummaries.size() }, displayCache: displayQueries.stats(),
    sql: rows.slice(0, 20).map(({ args, ...row }) => ({ ...row, plan: /^\s*select\b/i.test(row.sql) ? (() => { try { return originalPrepare(`EXPLAIN QUERY PLAN ${row.sql}`).all(...args); } catch { return null; } })() : null })),
  };
};

const app = express();
app.use(express.json({ limit: "10mb" }), parseCookiesMiddleware, (req, _res, next) => requests.run(req.path, next));
app.use("/api/trpc", createExpressMiddleware({ router: appRouter, createContext }));
if (mode === "agent") { app.use("/api/agent", agentEncryptionMiddleware); registerAgentHeartbeatRoute(app); registerAgentReportRoutes(app); }
else { app.use((req, _res, next) => { (req as any).agentToken = String(req.headers.authorization || "").replace(/^Bearer /, ""); next(); }); registerAgentHeartbeatRoute(app); }

const server = app.listen({ port: 0, host: "127.0.0.1", backlog: Number(process.env.JUSTFORWARD_BENCH_BACKLOG || 511) }, () => {
  process.send!({ type: "ready", port: (server.address() as { port: number }).port, tokens, agentVersion: AGENT_VERSION,
    fixture: { mode, users: userCount, hosts: hostCount, rules: (mode === "agent" ? hostCount : userCount) * rulesPerUnit, rulesPerUnit, services: serviceCount } });
});

process.on("message", async (m: any) => {
  try {
    if (m.type === "reset") { sqlStats = new Map(); loop.reset(); cpuStart = process.cpuUsage(); wallStart = performance.now(); eluStart = performance.eventLoopUtilization(); peakRss = process.memoryUsage().rss; }
    else if (m.type === "stats") return process.send!({ id: m.id, value: snapshot() });
    else if (m.type === "profileStart") { await post("Profiler.enable"); await post("Profiler.start"); }
    else if (m.type === "profileStop") fs.writeFileSync(path.join(directory, `${m.name || "server"}.cpuprofile`), JSON.stringify((await post("Profiler.stop")).profile));
    else if (m.type === "verifyWrite") return process.send!({ id: m.id, value: originalPrepare("SELECT name FROM forward_rules WHERE id = ?").get(m.ruleId)?.name });
    else if (m.type === "memoryAfterGc") {
      if (typeof globalThis.gc !== "function") throw new Error("Launch with --gc-check");
      for (let i = 0; i < 2; i++) { await new Promise<void>((r) => setImmediate(r)); globalThis.gc(); }
      const mem = process.memoryUsage(); return process.send!({ id: m.id, value: { heapMiB: mem.heapUsed / 1048576, rssMiB: mem.rss / 1048576, summaryCache: dashboardSummaries.size() } });
    } else if (m.type === "stop") { stopSummaries(); clearInterval(rssSampler); loop.disable(); profile.disconnect(); server.close(); await closeDatabase(); process.exit(0); }
    process.send!({ id: m.id, value: true });
  } catch (e) { process.send!({ id: m.id, error: String(e) }); }
});
