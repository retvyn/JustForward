import assert from "node:assert/strict";
import { test } from "node:test";
import React, { act, useState } from "react";
import { createRoot } from "react-dom/client";
import { Window } from "happy-dom";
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
import { buildLinkAvailabilityIndex, resolveLinkAvailability } from "@/lib/linkAvailability";
import { applyBatchSelection, createEntityIndex, createRuleViewCatalog, queryRuleViewCatalog } from "@/lib/viewModelIndex";
import { configureRuleTasks, dismissRuleTask, registerRuleTask, ruleTaskTracker, submitRuleTask, updateRuleTasks } from "@/lib/ruleTaskTracker";
import { assignRuleImportPorts, findRuleTransferPortConflict, parseFluxRuleTransferText, parseRuleTransferFile, parseRuleTransferText, RULE_TRANSFER_FILE_KIND, RULE_TRANSFER_FILE_VERSION, serializeFluxRuleTransferText, serializeRuleTransferText } from "@/lib/ruleTransfer";
import { parseCompatibleRuleTransferText, validateNyanpassImportTarget } from "@/lib/nyanpassImport";
import { useLocalTableLayout } from "@/hooks/useLocalTableLayout";
import { resolveEffectiveColumns, mergeAutoFitWidths } from "@/hooks/useAutoFitTableColumns";
import type { TableColumn, TableLayout } from "@shared/tableLayout";

async function withDom<T>(fn: (win: Window) => Promise<T> | T): Promise<T> {
  const win = new Window({ url: "https://panel.example.com/" });
  const prevAct = (globalThis as any).IS_REACT_ACT_ENVIRONMENT;
  const saved = new Map<string, PropertyDescriptor | undefined>();
  const keys = ["window", "document", "location", "history", "navigator", "localStorage", "sessionStorage", "HTMLElement", "HTMLInputElement", "Element", "Node", "Event", "MouseEvent", "KeyboardEvent", "MutationObserver", "ResizeObserver", "getComputedStyle", "requestAnimationFrame", "cancelAnimationFrame", "CSS", "addEventListener", "removeEventListener"] as const;
  for (const k of keys) {
    saved.set(k, Object.getOwnPropertyDescriptor(globalThis, k));
    const val = k === "ResizeObserver" ? class { observe() {} unobserve() {} disconnect() {} }
      : k === "requestAnimationFrame" ? (cb: FrameRequestCallback) => setTimeout(() => cb(Date.now()), 0)
      : k === "cancelAnimationFrame" ? (id: number) => clearTimeout(id)
      : (k === "addEventListener" || k === "removeEventListener") ? (win as any)[k].bind(win)
      : (win as any)[k];
    Object.defineProperty(globalThis, k, { configurable: true, writable: true, value: val });
  }
  (globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;
  const overlay = win.document.createElement("div");
  overlay.id = "justforward-overlay-root";
  win.document.body.appendChild(overlay);
  try {
    return await fn(win);
  } finally {
    (globalThis as any).IS_REACT_ACT_ENVIRONMENT = prevAct;
    for (const [k, desc] of saved) {
      if (desc) Object.defineProperty(globalThis, k, desc);
      else delete (globalThis as any)[k];
    }
    win.close();
  }
}

async function renderDom(win: Window, element: React.ReactElement) {
  const container = win.document.createElement("div");
  win.document.body.appendChild(container);
  const root = createRoot(container as unknown as Element);
  await act(async () => { root.render(element); });
  return {
    container,
    rerender: async (next: React.ReactElement) => { await act(async () => { root.render(next); }); },
    unmount: async () => { await act(async () => { root.unmount(); }); container.remove(); },
  };
}

test("live zh-CN <-> en switching updates labels in-place without unmounting form or captcha state", () => withDom(async (win) => {
  setLanguagePreference("zh-CN");
  await initializeLanguage();
  assert.equal(getLanguage(), "zh-CN");

  let mountCount = 0;
  function LiveForm() {
    useLanguage();
    const [username, setUsername] = useState("ops-admin");
    const [answer, setAnswer] = useState<LocalCaptchaAnswer | null>({ captchaId: "cap-1", captchaType: "concat", sliderValue: 42 });
    React.useEffect(() => { mountCount++; }, []);
    const challenge: LocalCaptchaChallenge = { kind: "concat", captchaId: "cap-1", width: 300, height: 156, splitY: 78, maxSlideX: 240, bgDataUrl: "data:image/png;base64,AA==", topDataUrl: "data:image/png;base64,AA==", expiresAt: Date.now() + 60_000 };
    return (
      <form>
        <h1>{t("转发规则")}</h1>
        <input id="live-user" value={username} onChange={(e) => setUsername(e.target.value)} />
        <LocalCaptchaField challenge={challenge} answer={answer} loading={false} refreshDisabled={false} refreshTitle={t("刷新验证码")} onChange={setAnswer} onRefresh={() => {}} />
        <span data-testid="slider-val">{answer?.sliderValue}</span>
      </form>
    );
  }

  const view = await renderDom(win, <LiveForm />);
  const input = view.container.querySelector("#live-user") as unknown as HTMLInputElement;
  assert.equal(view.container.querySelector("h1")?.textContent, "转发规则");
  assert.equal(input.value, "ops-admin");
  assert.equal(view.container.textContent?.includes("拼图验证码"), true);

  await act(async () => {
    setLanguagePreference("en");
    await initializeLanguage();
  });
  assert.equal(getLanguage(), "en");
  assert.equal(win.document.documentElement.lang, "en");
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
  setLanguagePreference("en");
  await initializeLanguage();

  const layoutView = await renderDom(win, (
    <LoginLayout siteTitle="AcmeForward" version="0.0.7" mode="login" subtitle="Sign in to console" toolbar={<span>EN</span>}>
      <button type="submit">Sign In</button>
    </LoginLayout>
  ));
  assert.match(layoutView.container.textContent || "", /AcmeForward/);
  assert.match(layoutView.container.textContent || "", /v0\.0\.7/);
  await layoutView.unmount();

  const blankTurnstile = await renderDom(win, (
    <AuthCaptchaSettingsFields
      enabled provider="random" turnstileSiteKey="" turnstileSecretKey=""
      onEnabledChange={() => {}} onProviderChange={() => {}} onTurnstileSiteKeyChange={() => {}} onTurnstileSecretKeyChange={() => {}}
    />
  ));
  assert.equal(blankTurnstile.container.querySelector("#auth-turnstile-site-key") !== null, true);
  const configuredTurnstile = await renderDom(win, (
    <AuthCaptchaSettingsFields
      enabled provider="random" turnstileSiteKey="0x4AAAA" turnstileSecretKey="secret"
      onEnabledChange={() => {}} onProviderChange={() => {}} onTurnstileSiteKeyChange={() => {}} onTurnstileSecretKeyChange={() => {}}
    />
  ));
  assert.equal((configuredTurnstile.container.textContent || "").length > 0, true);
  await blankTurnstile.unmount();
  await configuredTurnstile.unmount();

  const challenges: LocalCaptchaChallenge[] = [
    { kind: "slider", captchaId: "c1", width: 300, height: 156, pieceWidth: 50, maxSlideX: 250, bgDataUrl: "data:image/png;base64,AA==", pieceDataUrl: "data:image/png;base64,AA==", expiresAt: Date.now() + 60_000 },
    { kind: "word_click", captchaId: "c2", width: 300, height: 156, promptChars: ["A", "B"], bgDataUrl: "data:image/png;base64,AA==", expiresAt: Date.now() + 60_000 },
    { kind: "rotate", captchaId: "c3", size: 148, initialAngle: 90, imageDataUrl: "data:image/png;base64,AA==", expiresAt: Date.now() + 60_000 },
    { kind: "concat", captchaId: "c4", width: 300, height: 156, splitY: 78, maxSlideX: 240, bgDataUrl: "data:image/png;base64,AA==", topDataUrl: "data:image/png;base64,AA==", expiresAt: Date.now() + 60_000 },
  ];
  for (const ch of challenges) {
    const v = await renderDom(win, <LocalCaptchaField challenge={ch} answer={null} loading={false} refreshDisabled={false} refreshTitle="Refresh" onChange={() => {}} onRefresh={() => {}} />);
    assert.ok(v.container.querySelector("img"), `captcha ${ch.kind} must render image`);
    assert.equal(/[\u3400-\u9fff]/.test(v.container.textContent || ""), false, `English ${ch.kind} must not leak Chinese`);
    await v.unmount();
  }
}));

test("DatabaseHealthGate renders immediately on normal boot, blocks on confirmed outage, and recovers cleanly", () => withDom(async (win) => {
  setLanguagePreference("zh-CN");
  await initializeLanguage();
  const prevFetch = globalThis.fetch;
  let dbState: "healthy" | "unavailable" = "healthy";
  let invalidations = 0;
  globalThis.fetch = (async () => ({
    ok: true,
    json: async () => ({
      state: dbState,
      databaseType: "postgresql",
      reason: dbState === "unavailable" ? { code: "ECONNREFUSED", message: "数据库连接被拒绝", suggestion: "请检查数据库服务状态" } : undefined,
      checkedAt: new Date().toISOString(),
    }),
  })) as any;

  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  let view: Awaited<ReturnType<typeof renderDom>> | null = null;
  try {
    const origInv = qc.invalidateQueries.bind(qc);
    qc.invalidateQueries = ((...args: any[]) => { invalidations++; return (origInv as any)(...args); }) as any;

    view = await renderDom(win, (
      <QueryClientProvider client={qc}>
        <DatabaseHealthGate><div data-testid="app-body">READY</div></DatabaseHealthGate>
      </QueryClientProvider>
    ));
    assert.equal(view.container.querySelector('[data-testid="app-body"]')?.textContent, "READY", "must render children immediately during initial check");
    await act(async () => { await new Promise((r) => setTimeout(r, 20)); });
    assert.equal(invalidations, 0, "initial healthy response must not invalidate queries");

    // Transition to outage
    dbState = "unavailable";
    await act(async () => { await qc.refetchQueries({ queryKey: ["database-health"] }); });
    await act(async () => { await new Promise((r) => setTimeout(r, 20)); });
    assert.equal(view.container.querySelector('[data-testid="app-body"]'), null, "outage must block app content");
    assert.ok(view.container.querySelector('[role="alert"]'), "outage view must have role=alert");
    assert.equal(view.container.querySelector("form"), null, "outage view must never expose setup/login form");

    // Bilingual diagnostic rendering check
    setLanguagePreference("en");
    await initializeLanguage();
    const diagView = await renderDom(win, <DatabaseUnavailableView health={{ state: "unavailable", databaseType: "mysql", reason: { code: "ER_ACCESS", message: "数据库服务暂时无法访问", suggestion: "请联系管理员检查数据库服务和面板日志。" } } as any} checking={false} onRetry={() => {}} />);
    assert.equal(/[\u3400-\u9fff]/.test(diagView.container.textContent || ""), false, "English DB outage view must not leak Chinese");
    await diagView.unmount();

    // Recover back to healthy
    dbState = "healthy";
    await act(async () => { await qc.refetchQueries({ queryKey: ["database-health"] }); });
    await act(async () => { await new Promise((r) => setTimeout(r, 20)); });
    assert.equal(view.container.querySelector('[data-testid="app-body"]')?.textContent, "READY", `recovery must restore app content (data=${JSON.stringify(qc.getQueryData(["database-health"]))})`);
    assert.ok(invalidations >= 1, "recovery from outage must invalidate cached queries");
  } finally {
    await view?.unmount();
    qc.clear();
    globalThis.fetch = prevFetch;
  }
}));

test("batch rule selection, host summary, and async rule task notification lifecycle + recovery", () => withDom(async (win) => {
  setLanguagePreference("zh-CN");
  await initializeLanguage();
  const sel = new Set<number>();
  applyBatchSelection(sel, { type: "selectAll", ids: [10, 20, 30] });
  applyBatchSelection(sel, { type: "toggle", id: 20 });
  assert.deepEqual([...sel].sort((a, b) => a - b), [10, 30]);
  applyBatchSelection(sel, { type: "prune", validIds: new Set([30, 40]) });
  assert.deepEqual([...sel], [30]);

  const hostSum = await renderDom(win, <RuleBatchHostSummary hosts={[{ id: 1, name: "hk-01", address: "1.2.3.4" }, { id: 2, name: "jp-01", address: "5.6.7.8" }]} />);
  assert.match(hostSum.container.textContent || "", /hk-01/);
  await hostSum.unmount();

  const tid = "11111111-1111-4111-8111-111111111111";
  configureRuleTasks(7);
  const runningSnap = { id: tid, requestId: "req-1", queuePosition: 0, title: "批量启用规则", state: "running" as const, total: 4, completed: 2, succeeded: 2, failed: 0, skipped: 0, cancelled: 0, createdAt: Date.now() };
  registerRuleTask(7, "inst-A", runningSnap);
  assert.equal(ruleTaskTracker.snapshot().length, 1);

  const prog = await renderDom(win, <RuleTaskProgress task={runningSnap} onStop={() => {}} />);
  assert.match(prog.container.textContent || "", /50%/);
  assert.match(prog.container.textContent || "", /停止排队/);

  // Account switch isolates tasks
  configureRuleTasks(8);
  assert.equal(ruleTaskTracker.snapshot().length, 0);
  // Switching back recovers persisted running task from sessionStorage
  configureRuleTasks(7);
  assert.equal(ruleTaskTracker.snapshot().length, 1);

  // Server restart (different instanceId) marks task lost instead of replaying
  updateRuleTasks(7, "inst-B", [tid], [runningSnap]);
  assert.equal(ruleTaskTracker.snapshot()[0]?.lost, true);
  dismissRuleTask(tid);
  assert.equal(ruleTaskTracker.snapshot().length, 0);

  // Enqueue network drop recovery via lookup (never double-submits)
  const tid2 = "22222222-2222-4222-8222-222222222222";
  const doneSnap = { id: tid2, requestId: "req-2", queuePosition: 0, title: "导入规则", state: "completed" as const, total: 1, completed: 1, succeeded: 1, failed: 0, skipped: 0, cancelled: 0, createdAt: Date.now(), finishedAt: Date.now() };
  let enqueueCalls = 0, lookupCalls = 0;
  const resolved = await submitRuleTask({
    enqueue: async () => { enqueueCalls++; throw new Error("network dropped"); },
    lookup: async () => { lookupCalls++; return { instanceId: "inst-C", task: doneSnap }; },
  }, 7, "导入规则", []);
  assert.equal(enqueueCalls, 1);
  assert.equal(lookupCalls, 1);
  assert.equal(resolved.succeeded, 1);
  dismissRuleTask(tid2);
  await prog.unmount();
}));

test("Nyanpass, native JSON, TXT, and Flux-panel rule transfer import/export roundtrip", () => {
  const txt = serializeRuleTransferText([
    { sourcePort: 10001, targetIp: "1.2.3.4", targetPort: 443 },
    { sourcePort: 0, targetIp: "2001:db8::1", targetPort: 8443 },
  ]);
  const parsedTxt = parseRuleTransferText(txt);
  assert.equal(parsedTxt.ok, true);
  if (parsedTxt.ok) {
    assert.equal(parsedTxt.file.rules.length, 2);
    assert.equal(parsedTxt.file.rules[0].sourcePort, 10001);
    assert.equal(parsedTxt.file.rules[1].targetIp, "2001:db8::1");
  }

  const assigned = assignRuleImportPorts([{ sourcePort: 10001 }, { sourcePort: 0 }, { sourcePort: 0 }], [20001], true);
  assert.deepEqual(assigned.map((r) => r.sourcePort), [10001, 20001, 0]);
  const conflict = findRuleTransferPortConflict([
    { sourcePort: 9000 } as any, { sourcePort: 0 } as any, { sourcePort: 9000 } as any,
  ]);
  assert.deepEqual(conflict, { port: 9000, firstIndex: 0, secondIndex: 2 });

  const fluxText = serializeFluxRuleTransferText([
    { name: "web", sourcePort: 8080, targetIp: "2001:db8::2", targetPort: 443, failoverEnabled: true, failoverTargets: [{ targetIp: "9.9.9.9", targetPort: 443 }] },
  ]);
  const parsedFlux = parseFluxRuleTransferText(fluxText);
  assert.equal(parsedFlux.ok, true);
  if (parsedFlux.ok) {
    assert.equal(parsedFlux.validEntries.length, 1);
    assert.equal(parsedFlux.validEntries[0].failoverTargets.length, 1);
  }

  const nyJson = JSON.stringify([
    { name: "ny-edge", listen_port: 30001, dest: ["1.1.1.1:443", "[2001:db8::5]:8443"], dest_policy: "round", accept_proxy_protocol: 1, proxy_protocol: 3, speed_limit: 250000 },
  ]);
  const parsedNy = parseCompatibleRuleTransferText(nyJson);
  assert.equal(parsedNy.ok, true);
  if (parsedNy.ok) {
    assert.equal(parsedNy.file.importSource, "nyanpass");
    assert.equal(parsedNy.file.rules[0].proxyProtocolVersion, 2);
    assert.equal(parsedNy.file.rules[0].rateLimitMbps, 2);
    const nonAdminErr = validateNyanpassImportTarget(parsedNy.file.rules, {
      protocol: "tcp", scope: "local", admin: false,
      resource: { groupMode: "port", groupType: "host", forwardType: "gost", proxyProtocolReceive: true, proxyProtocolSend: true, proxyProtocolVersion: 2 },
    });
    assert.ok(nonAdminErr, "non-admin importing rate-limited ny rule must be rejected");
    const okErr = validateNyanpassImportTarget(parsedNy.file.rules, {
      protocol: "tcp", scope: "local", admin: true,
      resource: { groupMode: "port", groupType: "host", forwardType: "gost", proxyProtocolReceive: true, proxyProtocolSend: true, proxyProtocolVersion: 2 },
    });
    assert.equal(okErr, null);
  }

  const nativeBad = parseRuleTransferFile({ kind: RULE_TRANSFER_FILE_KIND, version: RULE_TRANSFER_FILE_VERSION, rules: [{ sourcePort: 8080, targetIp: "1.1.1.1", targetPort: 443, isEnabled: "yes" }] });
  assert.equal(nativeBad.ok, false, "coercible string booleans must be rejected");
});

test("link availability index and A-B-C multi-hop latency summary DOM rendering", () => withDom(async (win) => {
  setLanguagePreference("zh-CN");
  await initializeLanguage();

  const avail = resolveLinkAvailability({ label: "隧道", enabled: true, hostsLoaded: true, requiredNodes: [{ id: 1, available: true }, { id: 2, available: true }], probe: { latestLatencyMs: 28, latestLatencyAt: Date.now() } });
  assert.equal(avail.status, "available");
  const idx = buildLinkAvailabilityIndex({ hosts: [{ id: 1, isOnline: true }], tunnels: [], groups: [] });
  assert.ok(idx);

  const rawMsg = JSON.stringify({
    kind: "forward-via-tunnel",
    totalLatencyMs: 65,
    details: [
      { success: true, latencyMs: 25, routeLabel: "Entry-HK -> Exit-SG", fromHostId: 1, toHostId: 2, hopIndex: 0, hopCount: 2 },
      { success: true, latencyMs: 40, routeLabel: "Exit-SG -> api.example.com:443", fromHostId: 2, hopIndex: 1, hopCount: 2 },
    ],
  });
  const parsed = parseLinkTestMessage(rawMsg);
  const view = await renderDom(win, (
    <TooltipProvider>
      <LinkTestProbeView
        parsed={parsed} isSuccess isTesting={false}
        nodeMeta={{ "Entry-HK": { label: "Entry-HK", countryCode: "HK" }, "Exit-SG": { label: "Exit-SG", countryCode: "SG" } }}
      />
      <LinkTestLatencySummary parsed={parsed} isSuccess isTesting={false} />
    </TooltipProvider>
  ));
  const text = view.container.textContent || "";
  assert.match(text, /Entry-HK/);
  assert.match(text, /Exit-SG/);
  assert.match(text, /api\.example\.com:443/);
  assert.match(text, /25ms/);
  assert.match(text, /40ms/);
  assert.match(text, /65\s*ms/);

  // Pending segment preserves already-completed segment latency
  const partialParsed = parseLinkTestMessage(JSON.stringify({
    kind: "forward-via-tunnel",
    details: [
      { success: true, latencyMs: 18, routeLabel: "Entry-HK -> Exit-SG", pending: false },
      { success: false, latencyMs: null, routeLabel: "Exit-SG -> api.example.com:443", pending: true },
    ],
  }));
  await view.rerender(
    <TooltipProvider><LinkTestProbeView parsed={partialParsed} isSuccess={false} isTesting={false} /></TooltipProvider>,
  );
  const partialText = view.container.textContent || "";
  assert.match(partialText, /18\s*ms/);
  assert.match(partialText, /探测中/);
  await view.unmount();
}));

test("table layout persistence, auto-fit width resolution, and ListSettings column toggle/reset", () => withDom(async (win) => {
  const cols: readonly TableColumn<"name" | "port" | "actions">[] = [
    { id: "name", label: "名称", width: 160, min: 100, max: 400, required: true },
    { id: "port", label: "端口", width: 100, min: 80, max: 240 },
    { id: "actions", label: "操作", width: 120, min: 90, max: 260 },
  ];

  let api: ReturnType<typeof useLocalTableLayout<"name" | "port" | "actions">> | null = null;
  function Harness() { api = useLocalTableLayout("justforward.test.table", cols); return null; }
  const h = await renderDom(win, <Harness />);
  await act(async () => { api!.setColumnWidth("port", 999); });
  assert.equal(api!.widths.port, 240, "width must clamp to max");
  assert.match(win.localStorage.getItem("justforward.test.table") || "", /240/);
  await act(async () => { api!.resetColumnWidth("port"); });
  assert.equal(api!.widths.port, undefined);
  await h.unmount();

  const effective = resolveEffectiveColumns(cols, { name: 220 }, { port: 140, name: 350 });
  assert.equal(effective[0].width, 220, "explicit user width takes precedence over auto-fit");
  assert.equal(effective[1].width, 140, "auto-fit applies to non-overridden columns");
  const prev = { port: 140 };
  assert.equal(mergeAutoFitWidths(prev, { port: 141 }, cols), prev, "sub-threshold jitter preserves reference");

  let layout: TableLayout<"name" | "port" | "actions"> = { order: ["name", "port", "actions"], hidden: [], widths: {} };
  let resetCalls = 0;
  const settingsView = await renderDom(win, (
    <ListSettingsContent columns={[...cols]} layout={layout} onChange={(next) => { layout = next; }} onReset={() => { resetCalls++; }} />
  ));
  const resetBtn = Array.from(settingsView.container.querySelectorAll("button")).find((b) => (b.textContent || "").includes("恢复默认"))!;
  await act(async () => { resetBtn.click(); });
  assert.equal(resetCalls, 1);
  await settingsView.unmount();
}));

test("writeCachedHostMetrics deduplicates redundant localStorage writes across unchanged 2s polls", () => withDom((win) => {
  resetHostMetricsCacheDedupForTests();
  let writes = 0;
  const proto = Object.getPrototypeOf(win.localStorage);
  const origSetItem = proto.setItem;
  proto.setItem = function (this: Storage, k: string, v: string) {
    writes += 1;
    return origSetItem.call(this, k, v);
  };
  try {
    const base = { recordedAt: "2026-12-15T10:00:00.000Z", cpuUsage: 24, memoryUsage: 51, memoryUsed: 1024, networkIn: 5000, networkOut: 3000, networkSpeedIn: 120, networkSpeedOut: 80, uptime: 3600 };
    writeCachedHostMetrics(7, [{ ...base, networkSampleAgeMs: 1000, networkSampleReceivedAt: 1000 }]);
    assert.equal(writes, 1, "first metric snapshot must persist to localStorage");
    assert.equal(readCachedHostMetrics(7)[0]?.cpuUsage, 24);

    // Subsequent 2s poll updates volatile age/receipt timestamps only -> skip redundant JSON.stringify + localStorage.setItem.
    writeCachedHostMetrics(7, [{ ...base, networkSampleAgeMs: 3000, networkSampleReceivedAt: 3000 }]);
    assert.equal(writes, 1, "unchanged metric payload must not rewrite localStorage");

    // Genuine metric change persists immediately.
    writeCachedHostMetrics(7, [{ ...base, recordedAt: "2026-12-15T10:00:05.000Z", cpuUsage: 37, networkSampleAgeMs: 500, networkSampleReceivedAt: 5000 }]);
    assert.equal(writes, 2, "changed metric payload must update localStorage");
    assert.equal(readCachedHostMetrics(7)[0]?.cpuUsage, 37);
  } finally {
    proto.setItem = origSetItem;
  }
}));

test("queryRuleViewCatalog returns zero-copy indexed buckets on single-filter queries and filters compound queries accurately", () => {
  const hosts = [{ id: 1, name: "H1", ip: "10.0.0.1" }, { id: 2, name: "H2", ip: "10.0.0.2" }];
  const tunnels = [{ id: 10, name: "T10", entryHostId: 1, exitHostId: 2 }];
  const rules = [
    { id: 1, name: "Alpha", hostId: 1, tunnelId: 10, forwardType: "gost", sourcePort: 20001, targetIp: "1.1.1.1", targetPort: 443, userId: 5 },
    { id: 2, name: "Beta", hostId: 2, tunnelId: null, forwardType: "gost", sourcePort: 10002, targetIp: "8.8.8.8", targetPort: 53, userId: 6 },
    { id: 3, name: "Gamma", hostId: 1, tunnelId: 10, forwardType: "gost", sourcePort: 15003, targetIp: "9.9.9.9", targetPort: 443, userId: 6 },
  ];
  const catalog = createRuleViewCatalog(rules, createEntityIndex({ hosts, tunnels }));
  assert.equal(queryRuleViewCatalog(catalog, { category: "tunnel" }), catalog.byCategory.tunnel, "single category filter must reuse indexed bucket");
  assert.equal(queryRuleViewCatalog(catalog, { hostId: 1 }), catalog.byHostId.get(1), "single hostId filter must reuse indexed bucket");
  assert.equal(queryRuleViewCatalog(catalog, { userId: 6 }), catalog.byUserId.get(6), "single userId filter must reuse indexed bucket");
  const sorted = queryRuleViewCatalog(catalog, { category: "tunnel", sortBy: "port" });
  assert.notEqual(sorted, catalog.byCategory.tunnel, "sorted single-filter query must not mutate cached bucket");
  assert.deepEqual(sorted.map((r) => r.id), [3, 1]);
  assert.deepEqual(queryRuleViewCatalog(catalog, { category: "tunnel", userId: 6, search: "gamma" }).map((r) => r.id), [3]);
});
