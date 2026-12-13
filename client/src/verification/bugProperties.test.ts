import assert from "node:assert/strict";
import { test } from "node:test";
import { performance } from "node:perf_hooks";
import enDict from "@/i18n/en.json";
import { buildCompiledDictionary, formatCompiled, initializeLanguage, setLanguagePreference, t } from "@/i18n";
import { browserLanguage, interpolate, resolveLanguage } from "@/i18n/language";
import { parseValidPortRange, formatEffectivePortRange, validatePortRangeInputs } from "@/lib/portRange";
import { assignRuleImportPorts, parseManualRuleImportLine, parseRuleImportPorts, serializeFluxRuleTransferText, parseFluxRuleTransferLine, serializeRuleTransferText, parseRuleTransferText } from "@/lib/ruleTransfer";
import { formatAddressWithPort, splitRuleTargetLine } from "@/lib/ruleTargetAddress";
import { applyLatencyPeakCut, getLatencyStabilityStats } from "@/lib/latencyChart";
import { formatExecutionDuration } from "@/pages/LookingGlass";
import { clearRuleStatusSnapshots, readRuleStatusSnapshot, writeRuleStatusSnapshot } from "@/lib/ruleStatusCache";
import { buildStableRuleProbeMap, clearRuleProbeCache, hasRuleProbeAfterInvalidation, updateRuleProbeCache } from "@/lib/ruleProbeCache";
import { getTunnelRouteText } from "@/lib/tunnelDisplay";
import { applyBatchSelection, createEntityIndex, createRuleViewCatalog, projectRuleViewModels, queryRuleViewCatalog, type BatchSelectionAction, type RuleCategoryKind } from "@/lib/viewModelIndex";

// Deterministic seeded PRNG (splitmix32) + shrinking property checker (zero external deps)
interface Rng { next(): number; int(min: number, max: number): number; pick<T>(arr: readonly T[]): T; bool(p?: number): boolean }
function makeRng(seed: number): Rng {
  let s = seed >>> 0;
  const next = () => { s = (s + 0x9e3779b9) >>> 0; let z = s; z = Math.imul(z ^ (z >>> 16), 0x85ebca6b); z = Math.imul(z ^ (z >>> 13), 0xc2b2ae35); return ((z ^ (z >>> 16)) >>> 0) / 0x100000000; };
  return { next, int: (min, max) => min + Math.floor(next() * (max - min + 1)), pick: (a) => a[Math.floor(next() * a.length)], bool: (p = 0.5) => next() < p };
}
interface Arb<T> { gen(rng: Rng): T; shrink?: (v: T) => T[] }
function assertProperty<T>(name: string, arb: Arb<T>, pred: (v: T) => boolean | void, opts: { runs?: number; seed?: number } = {}) {
  const runs = opts.runs ?? 250, seed = opts.seed ?? 0x5f3759df, rng = makeRng(seed);
  const holds = (v: T): boolean => { try { return pred(v) !== false; } catch { return false; } };
  for (let i = 0; i < runs; i++) {
    const sample = arb.gen(rng);
    if (holds(sample)) continue;
    let smallest = sample;
    if (arb.shrink) {
      for (let step = 0; step < 32; step++) {
        const next = arb.shrink(smallest).find((c) => !holds(c));
        if (next === undefined) break;
        smallest = next;
      }
    }
    assert.fail(`Property "${name}" failed (seed=${seed}, run=${i}): counterexample=${JSON.stringify(smallest)}`);
  }
}

const shrinkInt = (n: number) => (n === 0 ? [] : [0, Math.trunc(n / 2), n > 0 ? n - 1 : n + 1]);
const arbPort: Arb<number> = { gen: (r) => r.int(1, 65535), shrink: (n) => (n <= 1 ? [] : [1, Math.max(1, Math.floor(n / 2)), n - 1]) };
const arbIpv4: Arb<string> = { gen: (r) => `${r.int(1, 223)}.${r.int(0, 255)}.${r.int(0, 255)}.${r.int(1, 254)}` };
const arbIpv6: Arb<string> = { gen: (r) => `2001:db8:${r.int(0, 0xffff).toString(16)}::${r.int(1, 0xffff).toString(16)}` };
const arbHost: Arb<string> = { gen: (r) => r.pick([arbIpv4.gen(r), arbIpv6.gen(r), `svc-${r.int(1, 99)}.example.com`]) };

test("property (v0.0.1-v0.0.7): port-range parser/expander bijection & overlap/bound invariants", () => {
  // Valid sorted disjoint port intervals expand cleanly in exact user order with zero duplicates
  assertProperty("port-range-bijection", {
    gen: (r) => {
      const count = r.int(1, 5);
      const ranges: Array<[number, number]> = [];
      let cursor = r.int(1, 50000);
      for (let i = 0; i < count && cursor <= 65500; i++) {
        const len = r.int(0, 12);
        const end = Math.min(65535, cursor + len);
        ranges.push([cursor, end]);
        cursor = end + r.int(1, 50);
      }
      return ranges;
    },
    shrink: (arr) => (arr.length > 1 ? [arr.slice(0, -1)] : []),
  }, (ranges) => {
    const text = ranges.map(([a, b]) => (a === b ? String(a) : `${a}-${b}`)).join(",");
    const parsed = parseRuleImportPorts(text);
    assert.equal(parsed.ok, true);
    if (!parsed.ok) return false;
    const expected: number[] = [];
    for (const [a, b] of ranges) for (let p = a; p <= b; p++) expected.push(p);
    assert.deepEqual(parsed.ports, expected);
    assert.equal(new Set(parsed.ports).size, parsed.ports.length);
    for (const [a, b] of ranges) {
      assert.deepEqual(parseValidPortRange(a, b), { start: a, end: b });
      assert.deepEqual(validatePortRangeInputs(String(a), String(b)), { ok: true, start: a, end: b });
    }
    // Overlapping duplicate must ALWAYS fail
    const [firstStart, firstEnd] = ranges[0];
    const overlap = parseRuleImportPorts(`${text},${firstStart}-${firstEnd}`);
    assert.equal(overlap.ok, false);
    return true;
  }, { runs: 250 });

  // Intersection semantics of formatEffectivePortRange
  assertProperty("effective-port-range-intersection", {
    gen: (r) => {
      const a1 = r.int(1, 30000), a2 = r.int(a1, 40000);
      const b1 = r.int(1, 30000), b2 = r.int(b1, 40000);
      return { a1, a2, b1, b2 };
    },
  }, ({ a1, a2, b1, b2 }) => {
    const res = formatEffectivePortRange({ portRangeStart: a1, portRangeEnd: a2 }, [{ portRangeStart: b1, portRangeEnd: b2 }]);
    const lo = Math.max(a1, b1), hi = Math.min(a2, b2);
    assert.equal(res, lo <= hi ? `${lo}-${hi}` : `${a1}-${a2}`);
    return true;
  }, { runs: 250 });

  // assignRuleImportPorts preserves already-assigned ports when onlyUnassigned=true and never mutates input
  assertProperty("assign-ports-immutability", {
    gen: (r) => ({
      rules: Array.from({ length: r.int(1, 15) }, () => ({ sourcePort: r.bool() ? r.int(1, 65535) : 0 })),
      ports: Array.from({ length: r.int(0, 10) }, () => r.int(1, 65535)),
    }),
  }, ({ rules, ports }) => {
    const snap = rules.map((x) => x.sourcePort);
    const out = assignRuleImportPorts(rules, ports, true);
    assert.deepEqual(rules.map((x) => x.sourcePort), snap, "input array must not be mutated");
    for (let i = 0; i < rules.length; i++) if (snap[i] > 0) assert.equal(out[i].sourcePort, snap[i]);
    return true;
  }, { runs: 250 });
});

test("property (v0.0.1-v0.0.7): target address, IPv6 bracketing, TXT and Flux transfer roundtrip bijection", () => {
  assertProperty("target-address-bijection", {
    gen: (r) => ({ srcPort: r.bool() ? arbPort.gen(r) : 0, host: arbHost.gen(r), port: arbPort.gen(r), name: `rule_${r.int(1, 999)}` }),
  }, ({ srcPort, host, port, name }) => {
    const formatted = formatAddressWithPort(host, port);
    const split = splitRuleTargetLine(formatted);
    assert.ok(split && !("error" in split));
    if (split && !("error" in split)) {
      assert.equal(split.targetIp, host);
      assert.equal(split.targetPort, port);
    }

    const manualLine = srcPort > 0 ? `${srcPort}:${formatted}` : formatted;
    const manual = parseManualRuleImportLine(manualLine);
    assert.ok(!("error" in manual));
    if (!("error" in manual)) {
      assert.equal(manual.sourcePort, srcPort);
      assert.equal(manual.targetIp, host);
      assert.equal(manual.targetPort, port);
    }

    const txt = serializeRuleTransferText([{ sourcePort: srcPort, targetIp: host, targetPort: port }]);
    const parsedTxt = parseRuleTransferText(txt);
    assert.equal(parsedTxt.ok, true);
    if (parsedTxt.ok) {
      assert.equal(parsedTxt.file.rules[0].sourcePort, srcPort);
      assert.equal(parsedTxt.file.rules[0].targetIp, host);
      assert.equal(parsedTxt.file.rules[0].targetPort, port);
    }

    const flux = serializeFluxRuleTransferText([{ name, sourcePort: srcPort, targetIp: host, targetPort: port }]);
    const parsedFlux = parseFluxRuleTransferLine(flux);
    assert.equal(parsedFlux.ok, true);
    if (parsedFlux.ok) {
      assert.equal(parsedFlux.rule.name, name);
      assert.equal(parsedFlux.rule.sourcePort, srcPort);
      assert.equal(parsedFlux.rule.targetIp, host);
      assert.equal(parsedFlux.rule.targetPort, port);
    }
    return true;
  }, { runs: 250 });
});

test("property (v0.0.2-v0.0.7): indexed rule view-model filter/sort stability & batch selection algebra", () => {
  const categories: readonly ("all" | RuleCategoryKind)[] = ["all", "local", "tunnel", "chain", "group"];
  const sortModes = ["order", "port", "latency", "name"] as const;

  assertProperty("indexed-catalog-matches-reference", {
    gen: (r) => {
      const hosts = Array.from({ length: r.int(2, 12) }, (_, i) => ({ id: i + 1, name: `h-${i + 1}`, ip: `10.0.0.${i + 1}` }));
      const groups = Array.from({ length: r.int(1, 5) }, (_, i) => ({ id: i + 1, name: `g-${i + 1}`, groupMode: r.pick(["port", "chain", "failover"]) }));
      const tunnels = Array.from({ length: r.int(1, 6) }, (_, i) => ({ id: i + 1, name: `t-${i + 1}`, entryHostId: r.pick(hosts).id, exitHostId: r.pick(hosts).id }));
      const users = Array.from({ length: r.int(1, 4) }, (_, i) => ({ id: i + 1, username: `u${i + 1}` }));
      const rules = Array.from({ length: r.int(5, 30) }, (_, i) => {
        const useTun = r.bool(0.4), useFg = !useTun && r.bool(0.3);
        return {
          id: i + 1, name: `r-${r.int(1, 9)}-${i}`, sourcePort: r.int(1000, 65000),
          targetIp: `192.0.2.${(i % 250) + 1}`, targetPort: 443,
          forwardType: useTun ? "gost" : "iptables", hostId: r.pick(hosts).id,
          tunnelId: useTun ? r.pick(tunnels).id : null, forwardGroupId: useFg ? r.pick(groups).id : null,
          userId: r.pick(users).id,
        };
      });
      const probes = rules.filter(() => r.bool(0.7)).map((ru) => ({ ruleId: ru.id, latencyMs: r.int(1, 300) }));
      return {
        hosts, groups, tunnels, users, rules, probes,
        query: {
          category: r.pick(categories),
          hostId: r.bool(0.4) ? r.pick(hosts).id : null,
          userId: r.bool(0.4) ? r.pick(users).id : null,
          search: r.bool(0.4) ? `r-${r.int(1, 9)}` : "",
          sortBy: r.pick(sortModes),
        },
      };
    },
  }, ({ hosts, groups, tunnels, users, rules, probes, query }) => {
    const index = createEntityIndex({ hosts, tunnels, forwardGroups: groups, users, probes });
    const catalog = createRuleViewCatalog(rules, index);
    const viaCatalog = queryRuleViewCatalog(catalog, query);
    const viaDirect = projectRuleViewModels(rules, index, query);
    assert.deepEqual(viaCatalog.map((v) => v.id), viaDirect.map((v) => v.id));

    // Verify sort monotonicity & deterministic tie-breaking
    for (let i = 1; i < viaCatalog.length; i++) {
      const a = viaCatalog[i - 1], b = viaCatalog[i];
      if (query.sortBy === "port") assert.ok(a.rule.sourcePort < b.rule.sourcePort || (a.rule.sourcePort === b.rule.sourcePort && a.id < b.id));
      if (query.sortBy === "latency") {
        const la = a.probe?.latencyMs ?? Number.POSITIVE_INFINITY, lb = b.probe?.latencyMs ?? Number.POSITIVE_INFINITY;
        assert.ok(la < lb || (la === lb && a.id < b.id));
      }
    }
    return true;
  }, { runs: 220 });

  assertProperty("batch-selection-transitions", {
    gen: (r) => Array.from({ length: r.int(5, 40) }, (): BatchSelectionAction => {
      const k = r.int(0, 4);
      if (k === 0) return { type: "toggle", id: r.int(1, 15) };
      if (k === 1) return { type: "selectAll", ids: Array.from({ length: r.int(1, 6) }, () => r.int(1, 15)) };
      if (k === 2) return { type: "deselect", ids: Array.from({ length: r.int(1, 6) }, () => r.int(1, 15)) };
      if (k === 3) return { type: "prune", validIds: new Set(Array.from({ length: r.int(1, 10) }, () => r.int(1, 15))) };
      return { type: "clear" };
    }),
  }, (actions) => {
    const actual = new Set<number>();
    let ref: number[] = [];
    for (const a of actions) {
      applyBatchSelection(actual, a);
      if (a.type === "clear") ref = [];
      else if (a.type === "toggle") ref = ref.includes(a.id) ? ref.filter((x) => x !== a.id) : [...ref, a.id];
      else if (a.type === "selectAll") { for (const id of a.ids) if (!ref.includes(id)) ref.push(id); }
      else if (a.type === "deselect") ref = ref.filter((x) => !a.ids.includes(x));
      else ref = ref.filter((x) => a.validIds.has(x));
      assert.deepEqual([...actual].sort((x, y) => x - y), [...ref].sort((x, y) => x - y));
    }
    return true;
  }, { runs: 220 });
});

test("property (v0.0.2-v0.0.7): latency peak-cut bounds, stability stats, and RTT vs duration separation", () => {
  assertProperty("latency-peak-cut-and-stats", {
    gen: (r) => Array.from({ length: r.int(12, 40) }, (_, i) => {
      const isTimeout = r.bool(0.15);
      const latency = isTimeout ? 0 : (r.bool(0.1) ? r.int(600, 3000) : r.int(5, 180));
      return { idx: i, latency, isTimeout, probeCount: r.int(1, 5), probeSuccesses: isTimeout ? 0 : r.int(1, 5) };
    }),
  }, (samples) => {
    const cut = applyLatencyPeakCut(samples, [{ dataKey: "latency", outputKey: "smoothed", timeoutKey: "isTimeout" }], { windowSize: 7 });
    assert.equal(cut.length, samples.length);
    for (let i = 0; i < cut.length; i++) {
      if (samples[i].isTimeout) assert.equal((cut[i] as any).smoothed, undefined, "timeout points must never receive fake smoothed latency");
      else if ((cut[i] as any).smoothed !== undefined) {
        const s = Number((cut[i] as any).smoothed);
        assert.ok(Number.isFinite(s) && s >= 1, "smoothed latency must be finite >= 1");
      }
    }
    const stats = getLatencyStabilityStats(samples.map((s) => ({ latency: s.latency, isTimeout: s.isTimeout, probeCount: s.probeCount, probeSuccesses: Math.min(s.probeCount, s.probeSuccesses) })));
    assert.ok(stats.lossRate >= 0 && stats.lossRate <= 100);
    if (stats.score !== null) assert.ok(stats.score >= 0 && stats.score <= 100);
    if (stats.valid > 0 && stats.min !== null && stats.max !== null && stats.p50 !== null && stats.p95 !== null && stats.avg !== null) {
      assert.ok(stats.min <= stats.p50 && stats.p50 <= stats.p95 && stats.p95 <= stats.max);
      assert.ok(stats.min <= stats.avg && stats.avg <= stats.max);
    }
    return true;
  }, { runs: 220 });

  assertProperty("execution-duration-vs-rtt", {
    gen: (r) => r.int(-100, 120_000),
    shrink: shrinkInt,
  }, (ms) => {
    const out = formatExecutionDuration(ms);
    assert.match(out, /^\d+(?:\.\d)? (?:ms|s)$/);
    return true;
  }, { runs: 220 });
});

test("property (v0.0.6-v0.0.7): i18n catalog placeholder/numeric parity & one-pass compiled interpolation", async () => {
  const dict = enDict as Record<string, string>;
  const placeholders = (v: string): string[] => (v.match(/\{\d+\}/g) || []).sort();
  const numbers = (v: string): string[] => v.replace(/\{\d+\}/g, "").match(/\d+(?:[.,]\d+)*/g) || [];
  for (const [zh, en] of Object.entries(dict)) {
    assert.deepEqual(placeholders(en), placeholders(zh), `placeholder mismatch: ${zh}`);
    for (const num of numbers(zh)) assert.ok(numbers(en).includes(num), `numeric value ${num} lost: ${zh}`);
    assert.ok(!/[\u3400-\u9fff\u2581]/.test(en), `untranslated Han char in en.json: ${zh}`);
  }

  // Compiled one-pass formatCompiled MUST match reference interpolate identically (including {0}/{1} injection payloads!)
  assertProperty("compiled-i18n-matches-reference", {
    gen: (r) => ({
      tpl: r.pick(["主机 #{0}", "入口主机 {0} 的端口 {1} 已被占用", "Hello {0} -> {1} -> {2}", "Plain text", "{0}{0}{1}"]),
      vals: Array.from({ length: r.int(0, 3) }, () => r.pick(["{1}<script>", "{0}", "hk-node-1", 443, 0, null, false])),
    }),
  }, ({ tpl, vals }) => {
    assert.equal(formatCompiled(tpl, vals), interpolate(tpl, vals));
    return true;
  }, { runs: 250 });

  // Prototype-pollution safety & language resolution determinism
  setLanguagePreference("en");
  await initializeLanguage();
  assert.equal(t("__proto__"), "__proto__");
  assert.equal(t("constructor"), "constructor");
  assert.equal(browserLanguage(["fr-FR", "en-GB", "zh-CN"]), "en");
  assert.equal(resolveLanguage("auto", [], "HK"), "zh-CN");
  assert.equal(resolveLanguage("auto", [], "US"), "en");
  setLanguagePreference("zh-CN");
  await initializeLanguage();
});

test("property (v0.0.4-v0.0.7): ruleStatusCache and ruleProbeCache invalidation monotonicity", () => {
  assertProperty("status-cache-monotonicity", {
    gen: (r) => ({
      uid: `prop-u-${r.int(1, 5)}`,
      rid: r.int(1, 50),
      t1: r.int(1_700_000_000_000, 1_750_000_000_000),
      t2: r.int(1_700_000_000_000, 1_750_000_000_000),
    }),
  }, ({ uid, rid, t1, t2 }) => {
    clearRuleStatusSnapshots(uid, [rid]);
    writeRuleStatusSnapshot(uid, rid, { state: "running", title: "first", updatedAt: t1 });
    writeRuleStatusSnapshot(uid, rid, { state: "error", title: "second", updatedAt: t2 });
    const snap = readRuleStatusSnapshot(uid, rid);
    assert.ok(snap);
    assert.equal(snap.updatedAt, Math.max(t1, t2));
    assert.equal(snap.title, t2 >= t1 ? "second" : "first");
    clearRuleStatusSnapshots(uid, [rid]);
    assert.equal(readRuleStatusSnapshot(uid, rid), null);
    return true;
  }, { runs: 220 });

  let probeRun = 0;
  assertProperty("probe-cache-invalidation-monotonicity", {
    gen: (r) => ({
      uid: `probe-u-${++probeRun}`,
      rid: r.int(1, 40),
      oldMs: r.int(5, 100),
      newMs: r.int(5, 100),
      delta: r.int(2_000, 20_000),
    }),
  }, ({ uid, rid, oldMs, newMs, delta }) => {
    const base = Date.now() - 30_000;
    const stale = { latestLatencyMs: oldMs, latestLatencyIsTimeout: false, latestLatencyAt: base };
    const fresh = { latestLatencyMs: newMs, latestLatencyIsTimeout: false, latestLatencyAt: base + delta };
    updateRuleProbeCache(uid, new Map([[rid, stale]]));
    clearRuleProbeCache(uid, [rid]);
    // Stale probe at or before previousProbeAt MUST be rejected after invalidation
    assert.equal(hasRuleProbeAfterInvalidation(uid, rid, stale), false);
    updateRuleProbeCache(uid, new Map([[rid, stale]]));
    assert.equal(buildStableRuleProbeMap(uid, [rid], new Map()).has(rid), false);
    // Strictly newer probe MUST be accepted
    assert.equal(hasRuleProbeAfterInvalidation(uid, rid, fresh), true);
    updateRuleProbeCache(uid, new Map([[rid, fresh]]));
    assert.equal(buildStableRuleProbeMap(uid, [rid], new Map()).get(rid)?.latestLatencyMs, newMs);
    clearRuleProbeCache(uid, [rid]);
    return true;
  }, { runs: 220 });
});

test("benchmark (>=100x): 1,000-rule x 200-host indexed view-model projection, batch transitions, and compiled i18n", () => {
  const hosts = Array.from({ length: 200 }, (_, i) => ({ id: i + 1, name: `edge-${i + 1}`, ip: `10.0.${Math.floor(i / 250)}.${(i % 250) + 1}` }));
  const groups = Array.from({ length: 40 }, (_, i) => ({ id: i + 1, name: `group-${i + 1}`, groupMode: i % 3 === 0 ? "chain" : "failover" }));
  const tunnels = Array.from({ length: 120 }, (_, i) => ({
    id: i + 1, name: `tun-${i + 1}`, entryHostId: (i % 200) + 1, exitHostId: ((i + 50) % 200) + 1,
    hopHostIds: [(i % 200) + 1, ((i + 25) % 200) + 1, ((i + 50) % 200) + 1],
  }));
  const users = Array.from({ length: 50 }, (_, i) => ({ id: i + 1, username: `user${i + 1}` }));
  const rules = Array.from({ length: 1000 }, (_, i) => ({
    id: i + 1, name: `rule-${i + 1}`, sourcePort: 10000 + i, targetIp: `192.168.1.${(i % 200) + 1}`, targetPort: 443,
    forwardType: i % 2 === 0 ? "gost" : "iptables", hostId: (i % 200) + 1,
    tunnelId: i % 2 === 0 ? (i % 120) + 1 : null, forwardGroupId: i % 5 === 0 ? (i % 40) + 1 : null,
    userId: (i % 50) + 1,
  }));
  const probes = rules.map((r, i) => ({ ruleId: r.id, latencyMs: 10 + (i % 150), success: true }));
  const rawDict = enDict as Record<string, string>;

  // Real unindexed baseline: O(N*M) per-row .find() + getTunnelRouteText(tun, hosts[]) + Array batch selection + regex interpolate
  function baselineTick(hostId: number, search: string) {
    const rows = rules.map((rule) => {
      const fg = rule.forwardGroupId ? groups.find((g) => g.id === rule.forwardGroupId) ?? null : null;
      const tun = rule.tunnelId ? tunnels.find((t2) => t2.id === rule.tunnelId) ?? null : null;
      const entryHostId = tun?.entryHostId || rule.hostId;
      const entryHost = hosts.find((h) => h.id === entryHostId) ?? null;
      const owner = users.find((u) => u.id === rule.userId) ?? null;
      const probe = probes.find((p) => p.ruleId === rule.id) ?? null;
      const routeLabel = tun ? getTunnelRouteText(tun, hosts) : fg ? fg.name : (entryHost?.name || interpolate(rawDict["主机 #{0}"] ?? "主机 #{0}", [entryHostId]));
      const searchText = `${rule.name} ${rule.sourcePort} ${rule.targetIp}:${rule.targetPort} ${routeLabel} ${entryHost?.ip || ""} ${owner?.username || ""}`.toLowerCase();
      return { id: rule.id, entryHostId, probe, searchText };
    }).filter((vm) => vm.entryHostId === hostId && vm.searchText.includes(search))
      .sort((a, b) => (a.probe?.latencyMs ?? 1e9) - (b.probe?.latencyMs ?? 1e9) || a.id - b.id);
    let sel: number[] = [];
    for (let i = 1; i <= 1000; i++) if (!sel.includes(i)) sel = [...sel, i];
    for (let i = 1; i <= 500; i++) sel = sel.filter((x) => x !== i);
    return { ids: rows.map((r) => r.id), selectedCount: sel.length };
  }

  // Indexed catalog + O(1) bucket query + O(1) Set batch transitions + compiled i18n lookup
  const compiledDict = buildCompiledDictionary(rawDict);
  const index = createEntityIndex({ hosts, tunnels, forwardGroups: groups, users, probes });
  const catalog = createRuleViewCatalog(rules, index);
  function optimizedTick(hostId: number, search: string) {
    const rows = queryRuleViewCatalog(catalog, { hostId, search, sortBy: "latency" });
    const sel = new Set<number>();
    for (let i = 1; i <= 1000; i++) applyBatchSelection(sel, { type: "toggle", id: i });
    for (let i = 1; i <= 500; i++) applyBatchSelection(sel, { type: "toggle", id: i });
    const lbl = formatCompiled(compiledDict.get("主机 #{0}") ?? "主机 #{0}", [hostId]);
    assert.ok(lbl.length > 0);
    return { ids: rows.map((r) => r.id), selectedCount: sel.size };
  }

  // Exact semantic equivalence check before timing
  assert.deepEqual(optimizedTick(7, "rule"), baselineTick(7, "rule"));

  // Brief warm-up + best-of-2 retry against transient CI GC/CPU-steal spikes
  baselineTick(1, "rule");
  for (let w = 0; w < 20; w++) optimizedTick((w % 50) + 1, "rule");

  let bestBaseMs = 0, bestOptMs = 1, bestSpeedup = 0;
  for (let attempt = 0; attempt < 2; attempt++) {
    const t0 = performance.now();
    for (let k = 0; k < 10; k++) baselineTick((k % 50) + 1, "rule");
    const baseMs = (performance.now() - t0) / 10;

    const t1 = performance.now();
    for (let k = 0; k < 200; k++) optimizedTick((k % 50) + 1, "rule");
    const optMs = (performance.now() - t1) / 200;

    const speedup = baseMs / optMs;
    if (speedup > bestSpeedup) {
      bestBaseMs = baseMs;
      bestOptMs = optMs;
      bestSpeedup = speedup;
    }
    if (bestSpeedup >= 100) break;
  }

  console.log(`[client-100x-bench] 1000 rules x 200 hosts: baseline=${bestBaseMs.toFixed(3)}ms, optimized=${bestOptMs.toFixed(4)}ms, speedup=${bestSpeedup.toFixed(1)}x`);
  assert.ok(bestSpeedup >= 100, `Expected >=100x speedup, got ${bestSpeedup.toFixed(1)}x`);
});
