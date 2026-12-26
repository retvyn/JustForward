import assert from "node:assert/strict";
import { test } from "node:test";
import { performance } from "node:perf_hooks";
import enDict from "@/i18n/en.json";
import { browserLanguage, buildCompiledDictionary, formatCompiled, initializeLanguage, interpolate, resolveLanguage, setLanguagePreference, t } from "@/i18n";
import { getHostPortPolicyView, isPortInHostPolicy, parseValidPortRange, formatEffectivePortRange, validatePortRangeInputs } from "@/lib/portRange";
import { serializeFluxRuleTransferText, parseFluxRuleTransferLine, parseFluxRuleTransferText } from "@/lib/ruleTransfer";
import { formatAddressWithPort, splitRuleTargetLine } from "@/lib/ruleTargetAddress";
import { applyLatencyPeakCut, getLatencyStabilityStats } from "@/lib/latencyChart";
import { formatExecutionDuration } from "@/pages/LookingGlass";
import { reconcileSettingsDraft, type SystemDraft } from "@/pages/Settings";
import { buildStableRuleProbeMap, clearRuleProbeCache, clearRuleStatusSnapshots, hasRuleProbeAfterInvalidation, readRuleStatusSnapshot, updateRuleProbeCache, writeRuleStatusSnapshot } from "@/lib/ruleStatusCache";
import { getTunnelRouteText } from "@/lib/tunnelDisplay";
import { applyBatchSelection, createEntityIndex, createRuleViewCatalog, formatRuleRemoteAddressesText, normalizeRuleResourceFilter, parseRemoteAddressesInput, parseRuleResourceFilter, projectRuleViewModels, queryRuleViewCatalog, resolveEditRuleRouteState, type BatchSelectionAction, type RuleCategoryKind } from "@/lib/viewModelIndex";
import { assertProperty as sharedAssertProperty, type Arbitrary, type Rng } from "@shared/propCheck";

type ExtRng = Rng & { pick<T>(arr: readonly T[]): T; bool(p?: number): boolean };
type SimpleArb<T> = { gen(rng: ExtRng): T; shrink?: (v: T) => T[] };
function assertProperty<T>(name: string, a: SimpleArb<T>, pred: (v: T) => boolean | void, opts: { runs?: number; seed?: number } = {}) {
  const mkTree = (value: T): { value: T; children: () => Iterable<any> } => ({ value, children: () => (a.shrink ? a.shrink(value).map(mkTree) : []) });
  const arb: Arbitrary<T> = { generate: (rng) => mkTree(a.gen({ ...rng, pick: (arr) => arr[rng.int(0, arr.length - 1)], bool: (p = 0.5) => rng.nextU32() / 0x100000000 < p })) };
  sharedAssertProperty(name, arb, pred, { runs: opts.runs ?? 250, seed: opts.seed ?? 0x5f3759df });
}

const shrinkInt = (n: number) => (n === 0 ? [] : [0, Math.trunc(n / 2), n > 0 ? n - 1 : n + 1]);
const arbPort = (r: ExtRng) => r.int(1, 65535);
const arbHost = (r: ExtRng) => r.pick([`${r.int(1, 223)}.${r.int(0, 255)}.${r.int(0, 255)}.${r.int(1, 254)}`, `2001:db8:${r.int(0, 0xffff).toString(16)}::${r.int(1, 0xffff).toString(16)}`, `svc-${r.int(1, 99)}.example.com`]);

test("property (v0.0.1-v0.0.7): port-range parser/policy bounds & effective intersection invariants", () => {
  assertProperty("port-range-validation-and-policy", { gen: (r) => { const start = r.int(1, 60000); return { start, end: Math.min(65535, start + r.int(0, 500)), extra: arbPort(r), probe: arbPort(r) }; } }, ({ start, end, extra, probe }) => {
    assert.deepEqual(parseValidPortRange(start, end), { start, end });
    assert.deepEqual(validatePortRangeInputs(String(start), String(end)), { ok: true, start, end });
    if (start < end) assert.equal(validatePortRangeInputs(String(end), String(start)).ok, false);
    assert.equal(isPortInHostPolicy(probe, getHostPortPolicyView({ portRangeStart: start, portRangeEnd: end, portAllowlist: String(extra) })), (probe >= start && probe <= end) || probe === extra);
    return true;
  }, { runs: 250 });

  assertProperty("effective-port-range-intersection", { gen: (r) => { const a1 = r.int(1, 30000), b1 = r.int(1, 30000); return { a1, a2: r.int(a1, 40000), b1, b2: r.int(b1, 40000) }; } }, ({ a1, a2, b1, b2 }) => {
    const lo = Math.max(a1, b1), hi = Math.min(a2, b2);
    assert.equal(formatEffectivePortRange({ portRangeStart: a1, portRangeEnd: a2 }, [{ portRangeStart: b1, portRangeEnd: b2 }]), lo <= hi ? `${lo}-${hi}` : `${a1}-${a2}`);
    return true;
  }, { runs: 250 });
});

test("property (v0.0.1-v0.0.7): target address, IPv6 bracketing, remote-addresses, and Flux transfer roundtrip bijection", () => {
  assertProperty("target-address-and-flux-bijection", { gen: (r) => ({ srcPort: r.bool() ? arbPort(r) : 0, host: arbHost(r), port: arbPort(r), extras: Array.from({ length: r.int(0, 3) }, () => ({ targetIp: arbHost(r), targetPort: arbPort(r) })), name: `rule_${r.int(1, 999)}` }) }, ({ srcPort, host, port, extras, name }) => {
    const split = splitRuleTargetLine(formatAddressWithPort(host, port));
    assert.ok(split && !("error" in split));
    if (split && !("error" in split)) { assert.equal(split.targetIp, host); assert.equal(split.targetPort, port); }
    const parsedRemote = parseRemoteAddressesInput(formatRuleRemoteAddressesText(host, port, extras));
    assert.equal(parsedRemote.error, undefined); assert.deepEqual(parsedRemote.targets, [{ targetIp: host, targetPort: port }, ...extras]);
    const flux = serializeFluxRuleTransferText([{ name, sourcePort: srcPort, targetIp: host, targetPort: port, failoverEnabled: extras.length > 0, failoverTargets: extras }]);
    const pf = parseFluxRuleTransferLine(flux); assert.equal(pf.ok, true);
    if (pf.ok) { assert.equal(pf.rule.name, name); assert.equal(pf.rule.sourcePort, srcPort); assert.equal(pf.rule.targetIp, host); assert.equal(pf.rule.targetPort, port); assert.equal(pf.rule.failoverEnabled, extras.length > 0); assert.deepEqual(pf.rule.failoverTargets, extras); }
    const pb = parseFluxRuleTransferText(flux); assert.equal(pb.ok, true); if (pb.ok) assert.equal(pb.validEntries.length, 1);
    return true;
  }, { runs: 250 });
});

test("property & behavioral: Settings dirty-field non-clobber reconciliation across background refetches", () => {
  const keys: ReadonlyArray<keyof SystemDraft> = ["panelUrl", "backendPort", "webPort", "captchaSiteKey", "captchaSecretKey", "captchaClearSecret", "accelUrl"];
  const arbDraft = (r: ExtRng): SystemDraft => ({ panelUrl: `https://panel-${r.int(1, 50)}.example.com:54322`, backendPort: String(r.int(10000, 60000)), webPort: String(r.int(10000, 60000)), captchaSiteKey: `site-${r.int(1, 999)}`, captchaSecretKey: r.bool() ? `sec-${r.int(1, 999)}` : "", captchaClearSecret: r.bool(), accelUrl: r.bool() ? `https://mirror-${r.int(1, 20)}.example.com` : "" });

  assertProperty("settings-dirty-non-clobber", { gen: (r) => ({ current: arbDraft(r), incoming: arbDraft(r), dirty: new Set(keys.filter(() => r.bool(0.45))), initialized: r.bool(0.8) }) }, ({ current, incoming, dirty, initialized }) => {
    const snapCur = { ...current }, snapIn = { ...incoming }, next = reconcileSettingsDraft(current, incoming, dirty, initialized);
    assert.deepEqual(current, snapCur); assert.deepEqual(incoming, snapIn);
    for (const k of keys) assert.equal(next[k], !initialized ? incoming[k] : dirty.has(k) ? current[k] : incoming[k], String(k));
    return true;
  }, { runs: 250 });

  const dirty = new Set<keyof SystemDraft>(), initialServer: SystemDraft = { panelUrl: "https://old.example.com:54322", backendPort: "54322", webPort: "54321", captchaSiteKey: "old-site", captchaSecretKey: "", captchaClearSecret: false, accelUrl: "" };
  let draft = reconcileSettingsDraft({ panelUrl: "", backendPort: "", webPort: "", captchaSiteKey: "", captchaSecretKey: "", captchaClearSecret: false, accelUrl: "" }, initialServer, dirty, false);
  assert.deepEqual(draft, initialServer);
  dirty.add("panelUrl"); dirty.add("accelUrl");
  draft = { ...draft, panelUrl: "https://new.example.com:54322", accelUrl: "https://mirror.example.com" };
  draft = reconcileSettingsDraft(draft, { ...initialServer, captchaSiteKey: "server-updated-site" }, dirty, true);
  assert.equal(draft.panelUrl, "https://new.example.com:54322"); assert.equal(draft.accelUrl, "https://mirror.example.com"); assert.equal(draft.captchaSiteKey, "server-updated-site");
  dirty.delete("panelUrl");
  draft = reconcileSettingsDraft(draft, { ...initialServer, panelUrl: "https://new.example.com:54322/", captchaSiteKey: "server-updated-site" }, dirty, true);
  assert.equal(draft.panelUrl, "https://new.example.com:54322/"); assert.equal(draft.accelUrl, "https://mirror.example.com");
});

test("property (v0.0.2-v0.0.7): indexed rule view-model filter/sort stability & batch selection algebra", () => {
  const categories: readonly ("all" | RuleCategoryKind)[] = ["all", "local", "tunnel", "chain", "group"], sortModes = ["order", "port", "latency", "name"] as const;
  assertProperty("indexed-catalog-matches-reference", {
    gen: (r) => {
      const hosts = Array.from({ length: r.int(2, 12) }, (_, i) => ({ id: i + 1, name: `h-${i + 1}`, ip: `10.0.0.${i + 1}` }));
      const groups = Array.from({ length: r.int(1, 5) }, (_, i) => ({ id: i + 1, name: `g-${i + 1}`, groupMode: r.pick(["port", "chain", "failover"]) }));
      const tunnels = Array.from({ length: r.int(1, 6) }, (_, i) => ({ id: i + 1, name: `t-${i + 1}`, entryHostId: r.pick(hosts).id, exitHostId: r.pick(hosts).id }));
      const users = Array.from({ length: r.int(1, 4) }, (_, i) => ({ id: i + 1, username: `u${i + 1}` }));
      const rules = Array.from({ length: r.int(5, 30) }, (_, i) => { const useTun = r.bool(0.4), useFg = !useTun && r.bool(0.3); return { id: i + 1, name: `r-${r.int(1, 9)}-${i}`, sourcePort: r.int(1000, 65000), targetIp: `192.0.2.${(i % 250) + 1}`, targetPort: 443, forwardType: useTun ? "gost" : "iptables", hostId: r.pick(hosts).id, tunnelId: useTun ? r.pick(tunnels).id : null, forwardGroupId: useFg ? r.pick(groups).id : null, userId: r.pick(users).id }; });
      const probes = rules.filter(() => r.bool(0.7)).map((ru) => ({ ruleId: ru.id, latencyMs: r.int(1, 300) }));
      return { hosts, groups, tunnels, users, rules, probes, query: { category: r.pick(categories), hostId: r.bool(0.4) ? r.pick(hosts).id : null, userId: r.bool(0.4) ? r.pick(users).id : null, search: r.bool(0.4) ? `r-${r.int(1, 9)}` : "", sortBy: r.pick(sortModes) } };
    },
  }, ({ hosts, groups, tunnels, users, rules, probes, query }) => {
    const index = createEntityIndex({ hosts, tunnels, forwardGroups: groups, users, probes }), viaCatalog = queryRuleViewCatalog(createRuleViewCatalog(rules, index), query);
    assert.deepEqual(viaCatalog.map((v) => v.id), projectRuleViewModels(rules, index, query).map((v) => v.id));
    for (let i = 1; i < viaCatalog.length; i++) {
      const a = viaCatalog[i - 1], b = viaCatalog[i];
      if (query.sortBy === "port") assert.ok(a.rule.sourcePort < b.rule.sourcePort || (a.rule.sourcePort === b.rule.sourcePort && a.id < b.id));
      if (query.sortBy === "latency") { const la = a.probe?.latencyMs ?? Infinity, lb = b.probe?.latencyMs ?? Infinity; assert.ok(la < lb || (la === lb && a.id < b.id)); }
    }
    return true;
  }, { runs: 220 });

  assertProperty("batch-selection-transitions", {
    gen: (r) => Array.from({ length: r.int(5, 40) }, (): BatchSelectionAction => {
      const k = r.int(0, 4), ids = () => Array.from({ length: r.int(1, 6) }, () => r.int(1, 15));
      return k === 0 ? { type: "toggle", id: r.int(1, 15) } : k === 1 ? { type: "selectAll", ids: ids() } : k === 2 ? { type: "deselect", ids: ids() } : k === 3 ? { type: "prune", validIds: new Set(Array.from({ length: r.int(1, 10) }, () => r.int(1, 15))) } : { type: "clear" };
    }),
  }, (actions) => {
    const actual = new Set<number>(); let ref: number[] = [];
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

  assertProperty("unified-view-model-helpers", { gen: (r) => ({ scope: r.pick(["all", "local", "tunnel", "chain", "group", "invalid", ""]), id: r.pick([null, -5, 0, r.int(1, 500)]), mode: r.pick(["port", "chain", "failover", "entry", null]), fetched: r.bool(), allowed: r.bool(0.8) }) }, ({ scope, id, mode, fetched, allowed }) => {
    const norm = normalizeRuleResourceFilter(id !== null ? `${scope}:${id}` : scope), parsed = parseRuleResourceFilter(norm);
    assert.equal(normalizeRuleResourceFilter(norm), norm);
    if (norm === "all") assert.deepEqual(parsed, { type: null, id: null }); else assert.equal(parsed.type === "local" || parsed.type === "tunnel", true);
    const rs = resolveEditRuleRouteState({ forwardGroupId: 42, forwardType: "gost", tunnelId: null, resourceAccessAllowed: allowed }, mode ? { groupMode: mode } : null, fetched);
    if (!mode) assert.equal(rs.forwardGroupId, !allowed || fetched ? null : 42);
    else assert.equal(rs.routeMode, mode === "port" ? "local" : mode === "chain" ? "chain" : "group");
    return true;
  }, { runs: 220 });
});

test("property (v0.0.2-v0.0.7): latency peak-cut bounds, stability stats, and RTT vs duration separation", () => {
  assertProperty("latency-peak-cut-and-stats", { gen: (r) => Array.from({ length: r.int(12, 40) }, (_, idx) => { const isTimeout = r.bool(0.15); return { idx, latency: isTimeout ? 0 : (r.bool(0.1) ? r.int(600, 3000) : r.int(5, 180)), isTimeout, probeCount: r.int(1, 5), probeSuccesses: isTimeout ? 0 : r.int(1, 5) }; }) }, (samples) => {
    const cut = applyLatencyPeakCut(samples, [{ dataKey: "latency", outputKey: "smoothed", timeoutKey: "isTimeout" }], { windowSize: 7 });
    assert.equal(cut.length, samples.length);
    for (let i = 0; i < cut.length; i++) {
      if (samples[i].isTimeout) assert.equal((cut[i] as any).smoothed, undefined);
      else if ((cut[i] as any).smoothed !== undefined) { const s = Number((cut[i] as any).smoothed); assert.ok(Number.isFinite(s) && s >= 1); }
    }
    const st = getLatencyStabilityStats(samples.map((s) => ({ latency: s.latency, isTimeout: s.isTimeout, probeCount: s.probeCount, probeSuccesses: Math.min(s.probeCount, s.probeSuccesses) })));
    assert.ok(st.lossRate >= 0 && st.lossRate <= 100);
    if (st.score !== null) assert.ok(st.score >= 0 && st.score <= 100);
    if (st.valid > 0 && st.min !== null && st.max !== null && st.p50 !== null && st.p95 !== null && st.avg !== null) {
      assert.ok(st.min <= st.p50 && st.p50 <= st.p95 && st.p95 <= st.max && st.min <= st.avg && st.avg <= st.max);
    }
    return true;
  }, { runs: 220 });

  assertProperty("execution-duration-vs-rtt", { gen: (r) => r.int(-100, 120_000), shrink: shrinkInt }, (ms) => { assert.match(formatExecutionDuration(ms), /^\d+(?:\.\d)? (?:ms|s)$/); return true; }, { runs: 220 });
});

test("property (v0.0.6-v0.0.7): i18n catalog placeholder/numeric parity & one-pass compiled interpolation", async () => {
  const placeholders = (v: string): string[] => (v.match(/\{\d+\}/g) || []).sort(), numbers = (v: string): string[] => v.replace(/\{\d+\}/g, "").match(/\d+(?:[.,]\d+)*/g) || [];
  for (const [zh, en] of Object.entries(enDict as Record<string, string>)) {
    assert.deepEqual(placeholders(en), placeholders(zh), `placeholder mismatch: ${zh}`);
    for (const num of numbers(zh)) assert.ok(numbers(en).includes(num), `numeric value ${num} lost: ${zh}`);
    assert.ok(!/[\u3400-\u9fff\u2581]/.test(en), `untranslated Han char in en.json: ${zh}`);
  }
  assertProperty("compiled-i18n-matches-reference", { gen: (r) => ({ tpl: r.pick(["主机 #{0}", "入口主机 {0} 的端口 {1} 已被占用", "Hello {0} -> {1} -> {2}", "Plain text", "{0}{0}{1}"]), vals: Array.from({ length: r.int(0, 3) }, () => r.pick(["{1}<script>", "{0}", "hk-node-1", 443, 0, null, false])) }) }, ({ tpl, vals }) => { assert.equal(formatCompiled(tpl, vals), interpolate(tpl, vals)); return true; }, { runs: 250 });
  setLanguagePreference("en"); await initializeLanguage();
  assert.equal(t("__proto__"), "__proto__"); assert.equal(t("constructor"), "constructor");
  assert.equal(browserLanguage(["fr-FR", "en-GB", "zh-CN"]), "en");
  assert.equal(resolveLanguage("auto", [], "HK"), "zh-CN"); assert.equal(resolveLanguage("auto", [], "US"), "en");
  setLanguagePreference("zh-CN"); await initializeLanguage();
});

test("property (v0.0.4-v0.0.7): ruleStatusCache and ruleProbeCache invalidation monotonicity", () => {
  assertProperty("status-cache-monotonicity", { gen: (r) => ({ uid: `prop-u-${r.int(1, 5)}`, rid: r.int(1, 50), t1: r.int(1_700_000_000_000, 1_750_000_000_000), t2: r.int(1_700_000_000_000, 1_750_000_000_000) }) }, ({ uid, rid, t1, t2 }) => {
    clearRuleStatusSnapshots(uid, [rid]);
    writeRuleStatusSnapshot(uid, rid, { state: "running", title: "first", updatedAt: t1 });
    writeRuleStatusSnapshot(uid, rid, { state: "error", title: "second", updatedAt: t2 });
    const snap = readRuleStatusSnapshot(uid, rid); assert.ok(snap);
    assert.equal(snap.updatedAt, Math.max(t1, t2)); assert.equal(snap.title, t2 >= t1 ? "second" : "first");
    clearRuleStatusSnapshots(uid, [rid]); assert.equal(readRuleStatusSnapshot(uid, rid), null);
    return true;
  }, { runs: 220 });

  let probeRun = 0;
  assertProperty("probe-cache-invalidation-monotonicity", { gen: (r) => ({ uid: `probe-u-${++probeRun}`, rid: r.int(1, 40), oldMs: r.int(5, 100), newMs: r.int(5, 100), delta: r.int(2_000, 20_000) }) }, ({ uid, rid, oldMs, newMs, delta }) => {
    const base = Date.now() - 30_000, stale = { latestLatencyMs: oldMs, latestLatencyIsTimeout: false, latestLatencyAt: base }, fresh = { latestLatencyMs: newMs, latestLatencyIsTimeout: false, latestLatencyAt: base + delta };
    updateRuleProbeCache(uid, new Map([[rid, stale]])); clearRuleProbeCache(uid, [rid]);
    assert.equal(hasRuleProbeAfterInvalidation(uid, rid, stale), false);
    updateRuleProbeCache(uid, new Map([[rid, stale]])); assert.equal(buildStableRuleProbeMap(uid, [rid], new Map()).has(rid), false);
    assert.equal(hasRuleProbeAfterInvalidation(uid, rid, fresh), true);
    updateRuleProbeCache(uid, new Map([[rid, fresh]])); assert.equal(buildStableRuleProbeMap(uid, [rid], new Map()).get(rid)?.latestLatencyMs, newMs);
    clearRuleProbeCache(uid, [rid]);
    return true;
  }, { runs: 220 });
});

test("benchmark (>=100x): 1,000-rule x 200-host indexed view-model projection, batch transitions, and compiled i18n", () => {
  const hosts = Array.from({ length: 200 }, (_, i) => ({ id: i + 1, name: `edge-${i + 1}`, ip: `10.0.${Math.floor(i / 250)}.${(i % 250) + 1}` }));
  const groups = Array.from({ length: 40 }, (_, i) => ({ id: i + 1, name: `group-${i + 1}`, groupMode: i % 3 === 0 ? "chain" : "failover" }));
  const tunnels = Array.from({ length: 120 }, (_, i) => ({ id: i + 1, name: `tun-${i + 1}`, entryHostId: (i % 200) + 1, exitHostId: ((i + 50) % 200) + 1, hopHostIds: [(i % 200) + 1, ((i + 25) % 200) + 1, ((i + 50) % 200) + 1] }));
  const users = Array.from({ length: 50 }, (_, i) => ({ id: i + 1, username: `user${i + 1}` }));
  const rules = Array.from({ length: 1000 }, (_, i) => ({ id: i + 1, name: `rule-${i + 1}`, sourcePort: 10000 + i, targetIp: `192.168.1.${(i % 200) + 1}`, targetPort: 443, forwardType: i % 2 === 0 ? "gost" : "iptables", hostId: (i % 200) + 1, tunnelId: i % 2 === 0 ? (i % 120) + 1 : null, forwardGroupId: i % 5 === 0 ? (i % 40) + 1 : null, userId: (i % 50) + 1 }));
  const probes = rules.map((r, i) => ({ ruleId: r.id, latencyMs: 10 + (i % 150), success: true })), rawDict = enDict as Record<string, string>;

  function baselineTick(hostId: number, search: string) {
    const rows = rules.map((rule) => {
      const fg = rule.forwardGroupId ? groups.find((g) => g.id === rule.forwardGroupId) ?? null : null, tun = rule.tunnelId ? tunnels.find((t2) => t2.id === rule.tunnelId) ?? null : null;
      const entryHostId = tun?.entryHostId || rule.hostId, entryHost = hosts.find((h) => h.id === entryHostId) ?? null, owner = users.find((u) => u.id === rule.userId) ?? null, probe = probes.find((p) => p.ruleId === rule.id) ?? null;
      const routeLabel = tun ? getTunnelRouteText(tun, hosts) : fg ? fg.name : (entryHost?.name || interpolate(rawDict["主机 #{0}"] ?? "主机 #{0}", [entryHostId]));
      return { id: rule.id, entryHostId, probe, searchText: `${rule.name} ${rule.sourcePort} ${rule.targetIp}:${rule.targetPort} ${routeLabel} ${entryHost?.ip || ""} ${owner?.username || ""}`.toLowerCase() };
    }).filter((vm) => vm.entryHostId === hostId && vm.searchText.includes(search)).sort((a, b) => (a.probe?.latencyMs ?? 1e9) - (b.probe?.latencyMs ?? 1e9) || a.id - b.id);
    let sel: number[] = [];
    for (let i = 1; i <= 1000; i++) if (!sel.includes(i)) sel = [...sel, i];
    for (let i = 1; i <= 500; i++) sel = sel.filter((x) => x !== i);
    return { ids: rows.map((r) => r.id), selectedCount: sel.length };
  }

  const compiledDict = buildCompiledDictionary(rawDict), catalog = createRuleViewCatalog(rules, createEntityIndex({ hosts, tunnels, forwardGroups: groups, users, probes }));
  function optimizedTick(hostId: number, search: string) {
    const rows = queryRuleViewCatalog(catalog, { hostId, search, sortBy: "latency" }), sel = new Set<number>();
    for (let i = 1; i <= 1000; i++) applyBatchSelection(sel, { type: "toggle", id: i });
    for (let i = 1; i <= 500; i++) applyBatchSelection(sel, { type: "toggle", id: i });
    assert.ok(formatCompiled(compiledDict.get("主机 #{0}") ?? "主机 #{0}", [hostId]).length > 0);
    return { ids: rows.map((r) => r.id), selectedCount: sel.size };
  }

  assert.deepEqual(optimizedTick(7, "rule"), baselineTick(7, "rule"));
  baselineTick(1, "rule");
  for (let w = 0; w < 50; w++) optimizedTick((w % 50) + 1, "rule");

  let bestBaseMs = 0, bestOptMs = 1, bestSpeedup = 0;
  for (let attempt = 0; attempt < 3; attempt++) {
    const t0 = performance.now(); for (let k = 0; k < 10; k++) baselineTick((k % 50) + 1, "rule"); const baseMs = (performance.now() - t0) / 10;
    const t1 = performance.now(); for (let k = 0; k < 200; k++) optimizedTick((k % 50) + 1, "rule"); const optMs = (performance.now() - t1) / 200;
    const speedup = baseMs / optMs;
    if (speedup > bestSpeedup) { bestBaseMs = baseMs; bestOptMs = optMs; bestSpeedup = speedup; }
    if (bestSpeedup >= 100) break;
  }
  console.log(`[client-100x-bench] 1000 rules x 200 hosts: baseline=${bestBaseMs.toFixed(3)}ms, optimized=${bestOptMs.toFixed(4)}ms, speedup=${bestSpeedup.toFixed(1)}x`);
  assert.ok(bestSpeedup >= 100, `Expected >=100x speedup, got ${bestSpeedup.toFixed(1)}x`);
});
