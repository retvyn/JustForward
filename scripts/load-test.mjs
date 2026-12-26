// Usage: node scripts/load-test.mjs [--quick] [--no-sql] [--agent] [--output=dist/load-test/result.json]
// Optional: --stages=paced-10,writes-10 --backlog=4096 --users=500 --connections=2048 --gc-check
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { fileURLToPath } from "node:url";
import { performance, monitorEventLoopDelay } from "node:perf_hooks";
import { build } from "esbuild";
import superjson from "superjson";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const opt = (n, d = "") => process.argv.find((a) => a.startsWith(`--${n}=`))?.slice(n.length + 3) ?? d;
const quick = process.argv.includes("--quick"), agentMode = process.argv.includes("--agent"), gcCheck = process.argv.includes("--gc-check");
const fixtureUsers = Number(opt("users", agentMode ? "50" : "500")), fixtureHosts = Number(opt("hosts", agentMode ? "20" : "50"));
const backlog = Number(opt("backlog", "511")), maxSockets = Number(opt("connections", "2048")), selectedStages = opt("stages") ? opt("stages").split(",") : null;
for (const [v, min, max, lbl] of [[fixtureUsers, 10, 5000, "--users (10..5000)"], [backlog, 1, 65535, "--backlog"], [maxSockets, 1, 2048, "--connections"]]) {
  if (!Number.isInteger(v) || v < min || v > max) throw new Error(`Invalid ${lbl}`);
}

const output = path.resolve(root, opt("output", "dist/load-test/result.json")), directory = fs.mkdtempSync(path.join(os.tmpdir(), "justforward-load-test-"));
const bundle = path.join(root, "dist/load-test/server.mjs"); fs.mkdirSync(path.dirname(output), { recursive: true });
const hardware = { cpu: os.cpus()[0].model, logicalCpus: os.cpus().length, ramGiB: os.totalmem() / 1073741824, platform: `${os.platform()} ${os.release()}`, node: process.version };

await build({
  entryPoints: [path.join(root, "scripts/load-test/server.ts")], outfile: bundle, bundle: true, platform: "node", target: "node22", format: "esm", packages: "external", alias: { "@shared": path.join(root, "shared") },
  banner: { js: "import {createRequire as __r} from 'node:module';import {fileURLToPath as __u} from 'node:url';import {dirname as __d} from 'node:path';const require=__r(import.meta.url),__filename=__u(import.meta.url),__dirname=__d(__filename);" },
});

const env = {
  ...Object.fromEntries(Object.entries(process.env).filter(([k]) => /^(path|systemroot|windir|temp|tmp|tmpdir|appdata|localappdata|userprofile|comspec|pathext|number_of_processors)$/i.test(k))),
  NODE_ENV: "production", DATABASE_TYPE: "sqlite", SQLITE_PATH: path.join(directory, "fixture.db"), DATABASE_CONFIG_PATH: path.join(directory, "database.json"),
  MYSQL_CONFIG_PATH: path.join(directory, "mysql.json"), JUSTFORWARD_JWT_SECRET_PATH: path.join(directory, "jwt.secret"), JUSTFORWARD_DEV_PANEL: "0",
  JUSTFORWARD_LOG_DIR: path.join(directory, "logs"), JUSTFORWARD_SEAMLESS_MIGRATION_STATE_PATH: path.join(directory, "migration.json"),
  JUSTFORWARD_BENCH_DIR: directory, JUSTFORWARD_BENCH_MODE: agentMode ? "agent" : "panel", JUSTFORWARD_BENCH_SQL: process.argv.includes("--no-sql") ? "0" : "1",
  TELEGRAM_BOT_POLLING: "false", JUSTFORWARD_BENCH_BACKLOG: String(backlog), JUSTFORWARD_BENCH_USERS: String(fixtureUsers), JUSTFORWARD_BENCH_HOSTS: String(fixtureHosts),
};

const logFd = fs.openSync(path.join(directory, "server.log"), "w");
const child = spawn(process.execPath, [...(gcCheck ? ["--expose-gc"] : []), bundle], { cwd: root, env, stdio: ["ignore", logFd, logFd, "ipc"], windowsHide: true });
fs.closeSync(logFd);

const pending = new Map(); let seq = 0, readyResolve, readyReject;
const ready = new Promise((res, rej) => { readyResolve = res; readyReject = rej; });
child.on("message", (m) => { if (m.type === "ready") readyResolve(m); else { const w = pending.get(m.id); pending.delete(m.id); m.error ? w?.reject(new Error(m.error)) : w?.resolve(m.value); } });
child.on("exit", (code) => { const e = new Error(`Benchmark server exited ${code}; see ${directory}/server.log`); readyReject(e); pending.forEach((w) => w.reject(e)); pending.clear(); });
const control = (type, fields = {}) => new Promise((res, rej) => { const id = ++seq, t = setTimeout(() => { pending.delete(id); rej(new Error(`Control timeout: ${type}`)); }, 60000); pending.set(id, { resolve: (v) => { clearTimeout(t); res(v); }, reject: (e) => { clearTimeout(t); rej(e); } }); child.send({ type, id, ...fields }); });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms)), httpAgent = new http.Agent({ keepAlive: true, maxSockets, maxFreeSockets: maxSockets });
for (const sig of ["SIGINT", "SIGTERM"]) process.once(sig, () => { httpAgent.destroy(); child.kill(); process.exit(sig === "SIGINT" ? 130 : 143); });
const httpRequest = (url, opts = {}) => new Promise((res, rej) => {
  const req = http.request(url, { agent: httpAgent, method: opts.method || "GET", headers: opts.headers }, (r) => { const bufs = []; r.on("data", (c) => bufs.push(c)); r.on("error", rej); r.on("end", () => res({ status: r.statusCode, text: Buffer.concat(bufs).toString("utf8") })); });
  req.setTimeout(30000, () => req.destroy(new Error("HTTP request timed out"))); req.on("error", rej); req.end(opts.body);
});

const tokenKeys = new Map();
const getKeys = (tok) => tokenKeys.get(tok) || tokenKeys.set(tok, Object.fromEntries([["enc", "v1"], ["mac", "mac"], ["auth", "auth"], ["id", "auth-id"]].map(([k, s]) => [k, crypto.createHash("sha256").update(`${tok}|justforward-agent-${s}`).digest()]))).get(tok);
const macInput = (iv, ct, ts) => { const b = Buffer.alloc(8); b.writeBigInt64BE(BigInt(ts)); return Buffer.concat([Buffer.from("v1"), iv, ct, b]); };
const encryptAgentReq = (tok, route, payload) => {
  const k = getKeys(tok), iv = crypto.randomBytes(16), ts = Date.now(), c = crypto.createCipheriv("aes-256-ctr", k.enc, iv), ct = Buffer.concat([c.update(JSON.stringify(payload), "utf8"), c.final()]);
  const body = JSON.stringify({ v: 1, iv: iv.toString("hex"), ct: ct.toString("hex"), ts, mac: crypto.createHmac("sha256", k.mac).update(macInput(iv, ct, ts)).digest("hex") });
  const nonce = crypto.randomBytes(16).toString("hex"), hash = crypto.createHash("sha256").update(body).digest("hex");
  return { body, authorization: `Bearer v1.${k.id.toString("hex").slice(0, 32)}.${ts}.${nonce}.${crypto.createHmac("sha256", k.auth).update(["v1", "POST", route, String(ts), nonce, hash].join("\n")).digest("hex")}` };
};
const decryptAgentRes = (tok, e) => {
  if (e?.v !== 1) return e;
  const k = getKeys(tok), iv = Buffer.from(e.iv, "hex"), ct = Buffer.from(e.ct, "hex"), got = Buffer.from(e.mac, "hex"), exp = crypto.createHmac("sha256", k.mac).update(macInput(iv, ct, e.ts)).digest();
  if (exp.length !== got.length || !crypto.timingSafeEqual(exp, got)) throw new Error("Invalid encrypted response MAC");
  const d = crypto.createDecipheriv("aes-256-ctr", k.enc, iv); return JSON.parse(Buffer.concat([d.update(ct), d.final()]).toString("utf8"));
};
const summarizeCpuProfile = (fp) => {
  if (!fs.existsSync(fp)) return [];
  const p = JSON.parse(fs.readFileSync(fp, "utf8")), nodes = new Map(p.nodes.map((n) => [n.id, n])), totals = new Map();
  p.samples.forEach((id, i) => { const f = nodes.get(id).callFrame, k = `${f.functionName || "(anonymous)"} ${f.url}:${f.lineNumber + 1}`; if (!["(idle)", "(program)"].includes(f.functionName)) totals.set(k, (totals.get(k) || 0) + (p.timeDeltas[i] || 0)); });
  const sum = [...totals.values()].reduce((a, b) => a + b, 0) || 1;
  return [...totals].sort((a, b) => b[1] - a[1]).slice(0, 15).map(([frame, us]) => ({ frame, sampledMs: us / 1000, percent: (us * 100) / sum }));
};
const quantile = (s, q) => (s.length ? s[Math.min(s.length - 1, Math.ceil(s.length * q) - 1)] : 0);
const summarize = (rows) => { const s = rows.map((r) => r.ms).sort((a, b) => a - b); return { requests: rows.length, p50: quantile(s, 0.5), p95: quantile(s, 0.95), p99: quantile(s, 0.99), max: s.at(-1) || 0, errors: rows.filter((r) => !r.okay).length }; };

const durationMs = quick ? 5000 : 20000, stages = []; let base, tokens, fixture, agentVersion;
const endpoints = [
  ["dashboard.stats", undefined], ["dashboard.trafficTotals", undefined], ["dashboard.trafficSeries", { hours: 24, bucketMinutes: 60 }],
  ["dashboard.trafficBreakdown", { hours: 24, limit: 30 }], ["dashboard.userTraffic", undefined], ["auth.me", undefined], ["tunnels.list", undefined],
  ["forwardGroups.list", undefined], ["rules.listPage", { page: 1, pageSize: 12 }], ["rules.listSummary", {}], ["hosts.listPage", { page: 1, pageSize: 12 }],
];
const trpc = async (u, name, input, mut = false) => {
  const json = JSON.stringify(superjson.serialize(input));
  const res = await httpRequest(`${base}/api/trpc/${name}${mut ? "" : `?input=${encodeURIComponent(json)}`}`, { method: mut ? "POST" : "GET", headers: { authorization: `Bearer ${tokens[u - 1]}`, ...(mut ? { "content-type": "application/json" } : {}) }, ...(mut ? { body: json } : {}) });
  const body = JSON.parse(res.text); if (res.status !== 200 || body.error || !body.result) throw new Error(`${name}: HTTP ${res.status} ${body.error?.json?.message || res.text.slice(0, 160)}`);
  return superjson.deserialize(body.result.data);
};
const agentCall = async (h, route, payload) => {
  const tok = `benchmark-agent-${h}`, req = agentMode ? encryptAgentReq(tok, `/api/agent/${route}`, payload) : { body: JSON.stringify(payload), authorization: `Bearer ${tok}` };
  const res = await httpRequest(`${base}/api/agent/${route}`, { method: "POST", headers: { authorization: req.authorization, "content-type": "application/json" }, body: req.body });
  const parsed = agentMode ? decryptAgentRes(tok, JSON.parse(res.text)) : JSON.parse(res.text);
  if (res.status !== 200 || parsed?.error || parsed?.success === false) throw new Error(`${route}: HTTP ${res.status}`); return parsed;
};

async function runStage(name, concurrency, kind, opts = {}) {
  if (selectedStages && !selectedStages.includes(name)) return;
  await control("reset"); if (opts.profile) await control("profileStart");
  const samples = new Map(), failures = [], agentSamples = [], agentFailures = []; let count = 0, failed = 0, ops = 0;
  const loop = monitorEventLoopDelay({ resolution: 10 }); loop.enable();
  const genCpu = process.cpuUsage(), started = performance.now(), deadline = started + durationMs;
  const hit = async (u, ep, mut = false) => {
    const t = performance.now(); let okay = true;
    try { await trpc(u, ep[0], ep[1], mut); } catch (e) { okay = false; failed++; if (failures.length < 5) failures.push(String(e?.message || e)); }
    (samples.get(ep[0]) || samples.set(ep[0], []).get(ep[0])).push({ ms: performance.now() - t, okay, at: t - started }); count++;
  };
  const agents = opts.agents ? Promise.all(Array.from({ length: fixture.hosts }, async (_, i) => {
    await sleep((i * 10000) / fixture.hosts);
    while (performance.now() < deadline) {
      const t = performance.now();
      try { await agentCall(i + 1, "heartbeat", { agentVersion, localState: { rules: [], tunnels: [], services: [] } }); if (agentMode) await agentCall(i + 1, "traffic", { reportId: `${i}-${Date.now()}`, reportProducerId: `bench-${i}`, stats: [{ ruleId: i * fixture.rulesPerUnit + 1, bytesIn: 1000, bytesOut: 2000, connections: 2 }] }); agentSamples.push(performance.now() - t); }
      catch (e) { agentFailures.push(String(e?.message || e)); }
      await sleep(Math.min(10000, Math.max(0, deadline - performance.now())));
    }
  })) : Promise.resolve();
  await Promise.all([agents, ...Array.from({ length: concurrency }, async (_, w) => {
    let cycle = 0; if (kind === "paced") await sleep((w * 1000) / concurrency);
    while (performance.now() < deadline) {
      const u = kind === "paced" || kind === "write" ? w + 2 : (ops++ % fixture.users) + 2;
      if (kind === "write") await hit(u, ["rules.update", { id: (u - 2) * fixture.rulesPerUnit + 1, name: `Bench edited ${w}-${cycle}` }], true);
      else if (kind === "paced") await Promise.all(([endpoints.slice(0, 8), endpoints.slice(8, 10), endpoints.slice(10, 11), endpoints.slice(11)][cycle % 4]).map((ep) => hit(u, ep)));
      else await hit(u, endpoints[(w + cycle) % endpoints.length]);
      cycle++; if (kind === "paced" || opts.pace) await sleep(Math.min(kind === "paced" ? 2000 : 1000, Math.max(0, deadline - performance.now())));
    }
  })]);
  const elapsedMs = performance.now() - started, stats = await control("stats"); if (opts.profile) await control("profileStop", { name });
  const genUsage = process.cpuUsage(genCpu); loop.disable(); agentSamples.sort((a, b) => a - b);
  const stage = {
    name, concurrency, kind, elapsedMs, rps: count / (elapsedMs / 1000), ...summarize([...samples.values()].flat()),
    endpoints: Object.fromEntries([...samples].map(([k, r]) => [k, summarize(r)])), server: stats, cpuHotspots: opts.profile ? summarizeCpuProfile(path.join(directory, `${name}.cpuprofile`)) : [],
    generator: { cpuOneCorePercent: (genUsage.user + genUsage.system) / (elapsedMs * 10), loopP99Ms: loop.percentile(99) / 1e6 }, failures,
    agents: { requests: agentSamples.length + agentFailures.length, errors: agentFailures.length, p95: quantile(agentSamples, 0.95), failures: agentFailures.slice(0, 5) },
  };
  stages.push(stage);
  console.log(`${name}: ${count} req, ${stage.rps.toFixed(1)} rps, p50=${stage.p50.toFixed(0)}ms p95=${stage.p95.toFixed(0)}ms p99=${stage.p99.toFixed(0)}ms errors=${failed}; server CPU=${stats.cpuOneCorePercent.toFixed(0)}% loopP99=${stats.loopP99Ms.toFixed(0)}ms SQL=${stats.sqlCalls}`);
  fs.writeFileSync(output, JSON.stringify({ generatedAt: new Date().toISOString(), hardware, fixture, durationMs, sqlInstrumentation: env.JUSTFORWARD_BENCH_SQL === "1", listenBacklog: backlog, httpPoolMaxSockets: maxSockets, directory, stages }, null, 2));
  await sleep(1000);
}

try {
  console.log(`Preparing isolated fixture in ${directory} ...`);
  const timeout = setTimeout(() => readyReject(new Error(`Startup timed out; see ${directory}/server.log`)), 90000);
  try { ({ port: base, tokens, fixture, agentVersion } = await ready); } finally { clearTimeout(timeout); }
  base = `http://127.0.0.1:${base}`;
  for (const ep of endpoints) await trpc(2, ...ep);
  assert.equal((await trpc(1, "rules.listPage", { page: 1, pageSize: 12 })).totalItems, 0, "admin default is own rules");
  assert.equal((await trpc(1, "rules.listPage", { page: 1, pageSize: 12, scope: "all" })).totalItems, fixture.rules);
  if (!agentMode) {
    const page = await trpc(2, "rules.listPage", { page: 1, pageSize: 12 }); assert.equal(page.totalItems, fixture.rulesPerUnit); assert.ok(page.items.every((r) => r.userId === 2));
    await assert.rejects(trpc(2, "rules.update", { id: fixture.rulesPerUnit + 1, name: "Forbidden" }, true));
    await trpc(2, "rules.update", { id: 1, name: "Bench verified write" }, true); assert.equal(await control("verifyWrite", { ruleId: 1 }), "Bench verified write");
  } else await agentCall(1, "heartbeat", { agentVersion, localState: { rules: [], tunnels: [], services: [] } });
  console.log("Smoke checks passed.");

  for (const c of quick ? [10] : [10, 50, 100, 200]) if (c <= fixtureUsers) await runStage(`paced-${c}`, c, "paced");
  const viewers = Math.min(quick ? 10 : 100, fixtureUsers); await runStage(`paced-${viewers}-with-${fixture.hosts}-agents`, viewers, "paced", { agents: true });
  for (const c of quick ? [10] : [10, 50, 100]) await runStage(`saturated-${c}`, c, "saturated");
  if (!quick) await runStage("saturated-100-profile", 100, "saturated", { profile: true });
  if (!agentMode) await runStage("writes-10", 10, "write", { pace: true });
  await runStage("read-recovery-10", 10, "paced");
  if (!stages.length) throw new Error("No matching benchmark stages selected");
  if (gcCheck) fs.writeFileSync(output, JSON.stringify({ ...JSON.parse(fs.readFileSync(output, "utf8")), memoryAfterGc: await control("memoryAfterGc") }, null, 2));
  console.log(`Result: ${output}\nTemporary DB/log retained: ${directory}`);
} finally {
  httpAgent.destroy();
  if (child.connected) { child.send({ type: "stop" }); await Promise.race([once(child, "exit"), sleep(5000)]); }
  if (child.exitCode === null) child.kill();
}
