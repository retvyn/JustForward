import assert from "node:assert/strict";
import { test } from "node:test";
import React, { act, useState } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { getLanguage, initializeLanguage, setLanguagePreference, t, useLanguage } from "@/i18n";
import DatabaseHealthGate, { DatabaseUnavailableView } from "@/components/DatabaseHealthGate";
import AuthCaptchaSettingsFields from "@/components/AuthCaptchaSettingsFields";
import LocalCaptchaField, { type LocalCaptchaAnswer, type LocalCaptchaChallenge } from "@/components/LocalCaptchaField";
import { LoginLayout } from "@/components/LoginLayout";
import { RuleTaskProgress } from "@/components/RuleTaskNotifications";
import { LinkTestLatencySummary, LinkTestProbeView, parseLinkTestMessage } from "@/components/LinkTestLatencySummary";
import { ListSettingsContent } from "@/components/ListSettings";
import { TooltipProvider } from "@/components/ui/tooltip";
import { RuleBatchHostSummary } from "@/components/rules/RuleBatchHostSummary";
import { readCachedHostMetrics, resetHostMetricsCacheDedupForTests, writeCachedHostMetrics } from "@/components/hosts/hostDisplay";
import { applyBatchSelection, buildLinkAvailabilityIndex, createEntityIndex, createRuleViewCatalog, queryRuleViewCatalog, resolveLinkAvailability } from "@/lib/viewModelIndex";
import { configureRuleTasks, dismissRuleTask, registerRuleTask, ruleTaskTracker, submitRuleTask, updateRuleTasks } from "@/lib/ruleTaskTracker";
import { parseFluxRuleTransferLine, parseFluxRuleTransferText, serializeFluxRuleTransferText } from "@/lib/ruleTransfer";
import { useLocalTableLayout } from "@/hooks/useLocalTableLayout";
import { resolveEffectiveColumns, mergeAutoFitWidths } from "@/hooks/useAutoFitTableColumns";
import type { TableColumn, TableLayout } from "@shared/tableLayout";
import { renderDom, withDom } from "./domHarness";

const IMG = "data:image/png;base64,AA==";
const tick = (ms = 20) => act(async () => { await new Promise((r) => setTimeout(r, ms)); });

test("live zh-CN <-> en switching updates labels in-place without unmounting form or captcha state", () => withDom(async (win) => {
  setLanguagePreference("zh-CN"); await initializeLanguage(); assert.equal(getLanguage(), "zh-CN");
  let mountCount = 0;
  function LiveForm() {
    useLanguage();
    const [username, setUsername] = useState("ops-admin");
    const [answer, setAnswer] = useState<LocalCaptchaAnswer | null>({ captchaId: "cap-1", captchaType: "concat", sliderValue: 42 });
    React.useEffect(() => { mountCount++; }, []);
    const challenge: LocalCaptchaChallenge = { kind: "concat", captchaId: "cap-1", width: 300, height: 156, splitY: 78, maxSlideX: 240, bgDataUrl: IMG, topDataUrl: IMG, expiresAt: Date.now() + 60_000 };
    return <form><h1>{t("转发规则")}</h1><input id="live-user" value={username} onChange={(e) => setUsername(e.target.value)} /><LocalCaptchaField challenge={challenge} answer={answer} loading={false} refreshDisabled={false} refreshTitle={t("刷新验证码")} onChange={setAnswer} onRefresh={() => {}} /><span data-testid="slider-val">{answer?.sliderValue}</span></form>;
  }
  const view = await renderDom(win, <LiveForm />), input = view.container.querySelector("#live-user") as unknown as HTMLInputElement;
  assert.equal(view.container.querySelector("h1")?.textContent, "转发规则");
  assert.equal(input.value, "ops-admin");
  assert.equal(view.container.textContent?.includes("拼图验证码"), true);

  await act(async () => { setLanguagePreference("en"); await initializeLanguage(); });
  assert.equal(getLanguage(), "en"); assert.equal(win.document.documentElement.lang, "en");
  assert.equal(mountCount, 1, "component must stay mounted across language switch");
  assert.equal(view.container.querySelector("h1")?.textContent, "Forwarding Rules");
  assert.equal(view.container.querySelector("#live-user") as unknown as HTMLInputElement, input, "same DOM input instance preserved");
  assert.equal(input.value, "ops-admin");
  assert.equal(view.container.querySelector('[data-testid="slider-val"]')?.textContent, "42");
  assert.equal(view.container.textContent?.includes("Slide Verification"), true);

  await act(async () => { setLanguagePreference("zh-CN"); await initializeLanguage(); });
  assert.equal(view.container.querySelector("h1")?.textContent, "转发规则");
  await view.unmount();
}));

test("login layout, Turnstile vs local captcha settings, and all 4 self-hosted captcha kinds render cleanly", () => withDom(async (win) => {
  setLanguagePreference("en"); await initializeLanguage();
  const layoutView = await renderDom(win, <LoginLayout siteTitle="AcmeForward" version="0.0.7" mode="login" subtitle="Sign in to console" toolbar={<span>EN</span>}><button type="submit">Sign In</button></LoginLayout>);
  assert.match(layoutView.container.textContent || "", /AcmeForward/); assert.match(layoutView.container.textContent || "", /v0\.0\.7/);
  await layoutView.unmount();

  const noop = () => {};
  const blank = await renderDom(win, <AuthCaptchaSettingsFields enabled provider="random" turnstileSiteKey="" turnstileSecretKey="" onEnabledChange={noop} onProviderChange={noop} onTurnstileSiteKeyChange={noop} onTurnstileSecretKeyChange={noop} />);
  assert.equal(blank.container.querySelector("#auth-turnstile-site-key") !== null, true);
  const cfg = await renderDom(win, <AuthCaptchaSettingsFields enabled provider="random" turnstileSiteKey="0x4AAAA" turnstileSecretKey="secret" onEnabledChange={noop} onProviderChange={noop} onTurnstileSiteKeyChange={noop} onTurnstileSecretKeyChange={noop} />);
  assert.ok((cfg.container.textContent || "").length > 0);
  await blank.unmount(); await cfg.unmount();

  const exp = Date.now() + 60_000;
  const challenges: LocalCaptchaChallenge[] = [
    { kind: "slider", captchaId: "c1", width: 300, height: 156, pieceWidth: 50, maxSlideX: 250, bgDataUrl: IMG, pieceDataUrl: IMG, expiresAt: exp },
    { kind: "word_click", captchaId: "c2", width: 300, height: 156, promptChars: ["A", "B"], bgDataUrl: IMG, expiresAt: exp },
    { kind: "rotate", captchaId: "c3", size: 148, initialAngle: 90, imageDataUrl: IMG, expiresAt: exp },
    { kind: "concat", captchaId: "c4", width: 300, height: 156, splitY: 78, maxSlideX: 240, bgDataUrl: IMG, topDataUrl: IMG, expiresAt: exp },
  ];
  for (const ch of challenges) {
    const v = await renderDom(win, <LocalCaptchaField challenge={ch} answer={null} loading={false} refreshDisabled={false} refreshTitle="Refresh" onChange={noop} onRefresh={noop} />);
    assert.ok(v.container.querySelector("img"), `captcha ${ch.kind} must render image`);
    assert.equal(/[\u3400-\u9fff]/.test(v.container.textContent || ""), false, `English ${ch.kind} must not leak Chinese`);
    await v.unmount();
  }
}));

test("DatabaseHealthGate renders immediately on normal boot, blocks on confirmed outage, and recovers cleanly", () => withDom(async (win) => {
  setLanguagePreference("zh-CN"); await initializeLanguage();
  const prevFetch = globalThis.fetch;
  let dbState: "healthy" | "unavailable" = "healthy", invalidations = 0;
  globalThis.fetch = (async () => ({ ok: true, json: async () => ({ state: dbState, databaseType: "postgresql", reason: dbState === "unavailable" ? { code: "ECONNREFUSED", message: "数据库连接被拒绝", suggestion: "请检查数据库服务状态" } : undefined, checkedAt: new Date().toISOString() }) })) as any;
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  let view: Awaited<ReturnType<typeof renderDom>> | null = null;
  try {
    const origInv = qc.invalidateQueries.bind(qc);
    qc.invalidateQueries = ((...args: any[]) => { invalidations++; return (origInv as any)(...args); }) as any;
    view = await renderDom(win, <QueryClientProvider client={qc}><DatabaseHealthGate><div data-testid="app-body">READY</div></DatabaseHealthGate></QueryClientProvider>);
    assert.equal(view.container.querySelector('[data-testid="app-body"]')?.textContent, "READY", "must render children immediately during initial check");
    await tick(); assert.equal(invalidations, 0, "initial healthy response must not invalidate queries");

    dbState = "unavailable";
    await act(async () => { await qc.refetchQueries({ queryKey: ["database-health"] }); }); await tick();
    assert.equal(view.container.querySelector('[data-testid="app-body"]'), null, "outage must block app content");
    assert.ok(view.container.querySelector('[role="alert"]'), "outage view must have role=alert");
    assert.equal(view.container.querySelector("form"), null, "outage view must never expose setup/login form");

    setLanguagePreference("en"); await initializeLanguage();
    const diagView = await renderDom(win, <DatabaseUnavailableView health={{ state: "unavailable", databaseType: "mysql", reason: { code: "ER_ACCESS", message: "数据库服务暂时无法访问", suggestion: "请联系管理员检查数据库服务和面板日志。" } } as any} checking={false} onRetry={() => {}} />);
    assert.equal(/[\u3400-\u9fff]/.test(diagView.container.textContent || ""), false, "English DB outage view must not leak Chinese");
    await diagView.unmount();

    dbState = "healthy";
    await act(async () => { await qc.refetchQueries({ queryKey: ["database-health"] }); }); await tick();
    assert.equal(view.container.querySelector('[data-testid="app-body"]')?.textContent, "READY");
    assert.ok(invalidations >= 1, "recovery from outage must invalidate cached queries");
  } finally { await view?.unmount(); qc.clear(); globalThis.fetch = prevFetch; }
}));

test("batch rule selection, host summary, and async rule task notification lifecycle + recovery", () => withDom(async (win) => {
  setLanguagePreference("zh-CN"); await initializeLanguage();
  const sel = new Set<number>();
  applyBatchSelection(sel, { type: "selectAll", ids: [10, 20, 30] });
  applyBatchSelection(sel, { type: "toggle", id: 20 }); assert.deepEqual([...sel].sort((a, b) => a - b), [10, 30]);
  applyBatchSelection(sel, { type: "prune", validIds: new Set([30, 40]) }); assert.deepEqual([...sel], [30]);

  const hostSum = await renderDom(win, <RuleBatchHostSummary hosts={[{ id: 1, name: "hk-01", address: "1.2.3.4" }, { id: 2, name: "jp-01", address: "5.6.7.8" }]} />);
  assert.match(hostSum.container.textContent || "", /hk-01/); await hostSum.unmount();

  const tid = "11111111-1111-4111-8111-111111111111", runningSnap = { id: tid, requestId: "req-1", queuePosition: 0, title: "批量启用规则", state: "running" as const, total: 4, completed: 2, succeeded: 2, failed: 0, skipped: 0, cancelled: 0, createdAt: Date.now() };
  configureRuleTasks(7); registerRuleTask(7, "inst-A", runningSnap); assert.equal(ruleTaskTracker.snapshot().length, 1);

  const prog = await renderDom(win, <RuleTaskProgress task={runningSnap} onStop={() => {}} />);
  assert.match(prog.container.textContent || "", /50%/); assert.match(prog.container.textContent || "", /停止排队/);
  configureRuleTasks(8); assert.equal(ruleTaskTracker.snapshot().length, 0);
  configureRuleTasks(7); assert.equal(ruleTaskTracker.snapshot().length, 1);
  updateRuleTasks(7, "inst-B", [tid], [runningSnap]); assert.equal(ruleTaskTracker.snapshot()[0]?.lost, true);
  dismissRuleTask(tid); assert.equal(ruleTaskTracker.snapshot().length, 0);

  const tid2 = "22222222-2222-4222-8222-222222222222", doneSnap = { id: tid2, requestId: "req-2", queuePosition: 0, title: "导入规则", state: "completed" as const, total: 1, completed: 1, succeeded: 1, failed: 0, skipped: 0, cancelled: 0, createdAt: Date.now(), finishedAt: Date.now() };
  let enqueueCalls = 0, lookupCalls = 0;
  const resolved = await submitRuleTask({ enqueue: async () => { enqueueCalls++; throw new Error("network dropped"); }, lookup: async () => { lookupCalls++; return { instanceId: "inst-C", task: doneSnap }; } }, 7, "导入规则", []);
  assert.equal(enqueueCalls, 1); assert.equal(lookupCalls, 1); assert.equal(resolved.succeeded, 1);
  dismissRuleTask(tid2); await prog.unmount();
}));

test("Flux-panel rule transfer import/export roundtrip and per-line diagnostics", () => {
  const fluxText = serializeFluxRuleTransferText([
    { name: "web", sourcePort: 8080, targetIp: "2001:db8::2", targetPort: 443, failoverEnabled: true, failoverTargets: [{ targetIp: "9.9.9.9", targetPort: 443 }] },
    { name: "auto-port", sourcePort: 0, targetIp: "1.2.3.4", targetPort: 8443 },
  ]);
  const parsed = parseFluxRuleTransferText(fluxText);
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    assert.equal(parsed.validEntries.length, 2); assert.equal(parsed.invalidEntries.length, 0);
    assert.equal(parsed.validEntries[0].sourcePort, 8080); assert.equal(parsed.validEntries[0].targetIp, "2001:db8::2");
    assert.equal(parsed.validEntries[0].failoverTargets.length, 1); assert.equal(parsed.validEntries[1].sourcePort, 0);
  }
  const mixed = parseFluxRuleTransferText("1.1.1.1:443|ok|10001\nbad-line-without-pipe\n2.2.2.2:80|bad-port|99999");
  assert.equal(mixed.ok, true);
  if (mixed.ok) { assert.equal(mixed.validEntries.length, 1); assert.equal(mixed.invalidEntries.length, 2); }
  assert.equal(parseFluxRuleTransferLine("999.999.1.1:443|bad-ip|1000").ok, false);
  assert.equal(parseFluxRuleTransferText("   \n  ").ok, false);
});

test("link availability index and A-B-C multi-hop latency summary DOM rendering", () => withDom(async (win) => {
  setLanguagePreference("zh-CN"); await initializeLanguage();
  assert.equal(resolveLinkAvailability({ label: "隧道", enabled: true, hostsLoaded: true, requiredNodes: [{ id: 1, available: true }, { id: 2, available: true }], probe: { latestLatencyMs: 28, latestLatencyAt: Date.now() } }).status, "available");
  assert.ok(buildLinkAvailabilityIndex({ hosts: [{ id: 1, isOnline: true }], tunnels: [], groups: [] }));

  const parsed = parseLinkTestMessage(JSON.stringify({ kind: "forward-via-tunnel", totalLatencyMs: 65, details: [{ success: true, latencyMs: 25, routeLabel: "Entry-HK -> Exit-SG", fromHostId: 1, toHostId: 2, hopIndex: 0, hopCount: 2 }, { success: true, latencyMs: 40, routeLabel: "Exit-SG -> api.example.com:443", fromHostId: 2, hopIndex: 1, hopCount: 2 }] }));
  const view = await renderDom(win, <TooltipProvider><LinkTestProbeView parsed={parsed} isSuccess isTesting={false} nodeMeta={{ "Entry-HK": { label: "Entry-HK", countryCode: "HK" }, "Exit-SG": { label: "Exit-SG", countryCode: "SG" } }} /><LinkTestLatencySummary parsed={parsed} isSuccess isTesting={false} /></TooltipProvider>);
  const text = view.container.textContent || "";
  for (const re of [/Entry-HK/, /Exit-SG/, /api\.example\.com:443/, /25ms/, /40ms/, /65\s*ms/]) assert.match(text, re);

  const partial = parseLinkTestMessage(JSON.stringify({ kind: "forward-via-tunnel", details: [{ success: true, latencyMs: 18, routeLabel: "Entry-HK -> Exit-SG", pending: false }, { success: false, latencyMs: null, routeLabel: "Exit-SG -> api.example.com:443", pending: true }] }));
  await view.rerender(<TooltipProvider><LinkTestProbeView parsed={partial} isSuccess={false} isTesting={false} /></TooltipProvider>);
  assert.match(view.container.textContent || "", /18\s*ms/); assert.match(view.container.textContent || "", /探测中/);
  await view.unmount();
}));

test("table layout persistence, auto-fit width resolution, and ListSettings column toggle/reset", () => withDom(async (win) => {
  const cols: readonly TableColumn<"name" | "port" | "actions">[] = [{ id: "name", label: "名称", width: 160, min: 100, max: 400, required: true }, { id: "port", label: "端口", width: 100, min: 80, max: 240 }, { id: "actions", label: "操作", width: 120, min: 90, max: 260 }];
  let api: ReturnType<typeof useLocalTableLayout<"name" | "port" | "actions">> | null = null;
  function Harness() { api = useLocalTableLayout("justforward.test.table", cols); return null; }
  const h = await renderDom(win, <Harness />);
  await act(async () => { api!.setColumnWidth("port", 999); });
  assert.equal(api!.widths.port, 240); assert.match(win.localStorage.getItem("justforward.test.table") || "", /240/);
  await act(async () => { api!.resetColumnWidth("port"); }); assert.equal(api!.widths.port, undefined);
  await h.unmount();

  const eff = resolveEffectiveColumns(cols, { name: 220 }, { port: 140, name: 350 });
  assert.equal(eff[0].width, 220); assert.equal(eff[1].width, 140);
  const prev = { port: 140 }; assert.equal(mergeAutoFitWidths(prev, { port: 141 }, cols), prev);

  let layout: TableLayout<"name" | "port" | "actions"> = { order: ["name", "port", "actions"], hidden: [], widths: {} }, resetCalls = 0;
  const sv = await renderDom(win, <ListSettingsContent columns={[...cols]} layout={layout} onChange={(next) => { layout = next; }} onReset={() => { resetCalls++; }} />);
  await act(async () => { Array.from(sv.container.querySelectorAll("button")).find((b) => (b.textContent || "").includes("恢复默认"))!.click(); });
  assert.equal(resetCalls, 1); await sv.unmount();
}));

test("writeCachedHostMetrics deduplicates redundant localStorage writes across unchanged 2s polls", () => withDom((win) => {
  resetHostMetricsCacheDedupForTests();
  let writes = 0;
  const proto = Object.getPrototypeOf(win.localStorage), origSetItem = proto.setItem;
  proto.setItem = function (this: Storage, k: string, v: string) { writes += 1; return origSetItem.call(this, k, v); };
  try {
    const base = { recordedAt: "2026-12-15T10:00:00.000Z", cpuUsage: 24, memoryUsage: 51, memoryUsed: 1024, networkIn: 5000, networkOut: 3000, networkSpeedIn: 120, networkSpeedOut: 80, uptime: 3600 };
    writeCachedHostMetrics(7, [{ ...base, networkSampleAgeMs: 1000, networkSampleReceivedAt: 1000 }]);
    assert.equal(writes, 1); assert.equal(readCachedHostMetrics(7)[0]?.cpuUsage, 24);
    writeCachedHostMetrics(7, [{ ...base, networkSampleAgeMs: 3000, networkSampleReceivedAt: 3000 }]);
    assert.equal(writes, 1, "unchanged metric payload must not rewrite localStorage");
    writeCachedHostMetrics(7, [{ ...base, recordedAt: "2026-12-15T10:00:05.000Z", cpuUsage: 37, networkSampleAgeMs: 500, networkSampleReceivedAt: 5000 }]);
    assert.equal(writes, 2); assert.equal(readCachedHostMetrics(7)[0]?.cpuUsage, 37);
  } finally { proto.setItem = origSetItem; }
}));

test("queryRuleViewCatalog returns zero-copy indexed buckets on single-filter queries and filters compound queries accurately", () => {
  const hosts = [{ id: 1, name: "H1", ip: "10.0.0.1" }, { id: 2, name: "H2", ip: "10.0.0.2" }], tunnels = [{ id: 10, name: "T10", entryHostId: 1, exitHostId: 2 }];
  const rules = [
    { id: 1, name: "Alpha", hostId: 1, tunnelId: 10, forwardType: "gost", sourcePort: 20001, targetIp: "1.1.1.1", targetPort: 443, userId: 5 },
    { id: 2, name: "Beta", hostId: 2, tunnelId: null, forwardType: "gost", sourcePort: 10002, targetIp: "8.8.8.8", targetPort: 53, userId: 6 },
    { id: 3, name: "Gamma", hostId: 1, tunnelId: 10, forwardType: "gost", sourcePort: 15003, targetIp: "9.9.9.9", targetPort: 443, userId: 6 },
  ];
  const catalog = createRuleViewCatalog(rules, createEntityIndex({ hosts, tunnels }));
  assert.equal(queryRuleViewCatalog(catalog, { category: "tunnel" }), catalog.byCategory.tunnel);
  assert.equal(queryRuleViewCatalog(catalog, { hostId: 1 }), catalog.byHostId.get(1));
  assert.equal(queryRuleViewCatalog(catalog, { userId: 6 }), catalog.byUserId.get(6));
  const sorted = queryRuleViewCatalog(catalog, { category: "tunnel", sortBy: "port" });
  assert.notEqual(sorted, catalog.byCategory.tunnel); assert.deepEqual(sorted.map((r) => r.id), [3, 1]);
  assert.deepEqual(queryRuleViewCatalog(catalog, { category: "tunnel", userId: 6, search: "gamma" }).map((r) => r.id), [3]);
});
