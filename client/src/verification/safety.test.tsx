import assert from "node:assert/strict";
import { test } from "node:test";
import { act } from "react";
import { QueryClient } from "@tanstack/react-query";
import { assessPanelBackendUrl, sanitizeExternalHttpUrl, sanitizeInternalRedirectPath } from "@/lib/panelBackendUrlWarning";
import { getPanelChangelogUrl } from "@/lib/panelUpgrade";
import { normalizeSiteBranding, readSiteBranding } from "@/lib/siteBranding";
import { avatarSrc } from "@/lib/avatar";
import { copyTextToClipboard } from "@/lib/clipboard";
import { downloadTextFile, MAX_DATA_URL_FALLBACK_LENGTH, sanitizeDownloadFilename } from "@/lib/fileDownload";
import { getHostPortPolicyView, isPortInHostPolicy, validatePortRangeInputs } from "@/lib/portRange";
import { parseFluxRuleTransferLine, parseFluxRuleTransferText, RULE_TRANSFER_MAX_FILE_SIZE, RULE_TRANSFER_MAX_IMPORT_COUNT } from "@/lib/ruleTransfer";
import { formatAddressWithPort, isValidRuleTargetHost, splitRuleTargetLine } from "@/lib/ruleTargetAddress";
import { buildUserRuleLimitBadges, parseRemoteAddressesInput } from "@/lib/viewModelIndex";
import { resolveForwardRuleVisualStatus } from "@/lib/forwardRuleStatus";
import { resolvePortForwardOperationalStatus, resolveTunnelOperationalStatus } from "@/lib/operationalStatus";
import { dashboardCacheScope, installDashboardCache, readDashboardSnapshot } from "@/lib/dashboardCache";
import { readCachedHostMetrics } from "@/components/hosts/hostDisplay";
import { buildStableRuleProbeMap, clearRuleProbeCache, clearRuleStatusSnapshots, readRuleStatusSnapshots, resetRuleProbeCache, RULE_STATUS_CACHE_STORAGE_PREFIX, updateRuleProbeCache } from "@/lib/ruleStatusCache";
import { readSidebarPresentation } from "@/lib/sidebarPresentation";
import { getTunnelCardRouteSummary, tunnelEndpointName, tunnelHopHostName } from "@/lib/tunnelDisplay";
import { configureRuleTasks, registerRuleTask, ruleTaskTracker } from "@/lib/ruleTaskTracker";
import { initializeLanguage } from "@/i18n";
import { usePageVisible } from "@/hooks/usePageVisible";
import { AUTH_SESSION_CHECK_INTERVAL_MS, pickLoginNotice, retryAuthCheck, SESSION_EXPIRED_NOTICE } from "@/lib/queryPolicy";
import { ACCOUNT_DISABLED_ERR_MSG, SESSION_REPLACED_ERR_MSG, UNAUTHED_ERR_MSG } from "@shared/const";
import { resolveClientRoute } from "@shared/clientRoutes";
import MotionPolicy, { useMotionEnabled } from "@/components/MotionPolicy";
import { KumoPortalProvider } from "@cloudflare/kumo/utils";
import { renderDom, withDom } from "./domHarness";

test("untrusted URL, redirect, branding, avatar, and changelog XSS vectors are rejected", () => {
  for (const bad of ["javascript:alert(1)", "JAVASCRIPT:alert(document.cookie)", "data:text/html,<script>alert(1)</script>", "vbscript:msgbox(1)", "file:///etc/passwd", "https://evil.com/\r\nSet-Cookie:a=b", "", "not a url"]) {
    assert.equal(sanitizeExternalHttpUrl(bad), null, bad);
    assert.equal(getPanelChangelogUrl("0.0.7", bad), "https://github.com/retvyn/JustForward/releases/tag/v0.0.7");
    assert.equal(getPanelChangelogUrl("0.0.7", null, { enabled: true, url: bad }), "https://github.com/retvyn/JustForward/releases/tag/v0.0.7");
  }
  assert.equal(sanitizeExternalHttpUrl("https://github.com/retvyn/JustForward/releases/tag/v0.0.7"), "https://github.com/retvyn/JustForward/releases/tag/v0.0.7");
  assert.equal(getPanelChangelogUrl("0.1.0", null, { enabled: true, url: "https://mirror.example.com/" }), "https://mirror.example.com/https://github.com/retvyn/JustForward/releases/tag/v0.1.0");
  assert.equal(getPanelChangelogUrl("0.1.0", null, { enabled: false, url: "https://mirror.example.com/" }), "https://github.com/retvyn/JustForward/releases/tag/v0.1.0");
  for (const bad of ["//evil.com/phish", "/\\evil.com", "https://evil.com", "javascript:alert(1)", "/ok\nSet-Cookie:x=1", ""]) assert.equal(sanitizeInternalRedirectPath(bad, "/login"), "/login", bad);
  assert.equal(sanitizeInternalRedirectPath("/rules?tab=tunnel", "/login"), "/rules?tab=tunnel");
  for (const bad of ["javascript:alert(1)", "data:text/html,<svg onload=alert(1)>", "data:image/svg+xml;base64,PHN2Zy8+", `data:image/png;base64,${"A".repeat(200_000)}`]) {
    assert.equal(normalizeSiteBranding({ siteTitle: "Test", siteLogoDataUrl: bad }).siteLogoDataUrl, "");
    assert.equal(avatarSrc(bad, "u1").startsWith("data:image/svg+xml"), true); assert.notEqual(avatarSrc(bad, "u1"), bad);
  }
});

test("download sanitization neutralizes path traversal, executable MIMEs, and cleans up DOM/blob URLs", () => {
  assert.equal(sanitizeDownloadFilename("../../etc/passwd\x00.txt"), ".._.._etc_passwd_.txt");
  assert.equal(sanitizeDownloadFilename("   ...  "), "justforward-download.txt");
  assert.equal(sanitizeDownloadFilename("<script>alert(1)</script>.json").includes("<"), false);

  const links: Array<{ href: string; download: string; rel: string; removed: boolean; clicked: boolean }> = [], revoked: string[] = [], tasks: Array<() => void> = [];
  const mkRt = (failBlob: boolean) => ({
    createBlob: (c: string, m: string) => { if (failBlob) throw new Error("no blob"); return { c, m }; },
    createObjectUrl: () => "blob:https://panel.example.com/123", revokeObjectUrl: (u: string) => { revoked.push(u); },
    createLink: () => { const r = { href: "", download: "", rel: "", style: { display: "" }, removed: false, clicked: false, click() { r.clicked = true; } }; links.push(r); return r; },
    appendLink: () => {}, removeLink: (l: any) => { l.removed = true; }, schedule: (cb: () => void) => { tasks.push(cb); return 1; },
  });
  assert.equal(downloadTextFile("rules.json", '{"a":1}', "application/json", mkRt(false)), "blob");
  assert.equal(links[0].rel, "noopener"); assert.equal(links[0].clicked, true);
  tasks.forEach((fn) => fn()); assert.equal(links[0].removed, true); assert.deepEqual(revoked, ["blob:https://panel.example.com/123"]);
  for (const mime of ["text/html", "image/svg+xml", "application/xhtml+xml", "text/javascript", "application/javascript"]) {
    const idx = links.length;
    assert.equal(downloadTextFile("x.html", "<script>alert(1)</script>", mime, mkRt(true)), "data");
    assert.ok(links[idx].href.startsWith("data:application/octet-stream,"), mime);
  }
  assert.throws(() => downloadTextFile("big.txt", "x".repeat(MAX_DATA_URL_FALLBACK_LENGTH + 1), "text/plain", mkRt(true)));
});

test("clipboard fallback preserves dialog focus and never leaks temporary textarea", () => withDom(async (win) => {
  const dlg = win.document.createElement("div"), btn = win.document.createElement("button");
  dlg.setAttribute("role", "dialog"); dlg.setAttribute("data-state", "open"); dlg.appendChild(btn); win.document.body.appendChild(dlg);
  btn.focus(); (win.document as any).execCommand = () => true;
  assert.equal(await copyTextToClipboard("secret-token-value"), true);
  assert.equal(win.document.querySelectorAll("textarea").length, 0);
  assert.equal(win.document.activeElement, btn);
  assert.equal(await copyTextToClipboard(""), false);
}));

test("backend panel URL assessment catches loopback, private/CGNAT/link-local, and malformed URLs", () => {
  for (const u of ["http://localhost:54322", "http://sub.localhost:54322", "http://127.0.0.1:54322", "http://[::1]:54322", "http://0.0.0.0:54322", "http://[::ffff:127.0.0.1]:54322"]) assert.equal(assessPanelBackendUrl(u).level, "loopback", u);
  for (const u of ["http://10.0.0.5:54322", "http://172.16.4.2:54322", "http://192.168.1.10:54322", "http://100.64.0.1:54322", "http://169.254.1.1:54322", "http://[fe80::1]:54322", "http://[fd12::1]:54322"]) assert.equal(assessPanelBackendUrl(u).level, "private", u);
  for (const u of ["", "javascript:alert(1)", "ftp://1.2.3.4", "not-a-url"]) assert.equal(assessPanelBackendUrl(u).level, "missing", u);
  assert.equal(assessPanelBackendUrl("https://panel.example.com:54322").level, "ok");
  assert.equal(assessPanelBackendUrl("http://203.0.113.10:54322").level, "ok");
});

test("port-range, target-address, and remote-address validation enforce strict bounds", () => {
  for (const [a, b] of [["0", "100"], ["100", "65536"], ["200", "100"], ["100", ""]]) assert.equal(validatePortRangeInputs(a, b).ok, false);
  assert.deepEqual(validatePortRangeInputs("10000", "20000"), { ok: true, start: 10000, end: 20000 });
  assert.equal(parseFluxRuleTransferText("a".repeat(RULE_TRANSFER_MAX_FILE_SIZE + 1)).ok, false);
  assert.equal(parseFluxRuleTransferText(Array.from({ length: RULE_TRANSFER_MAX_IMPORT_COUNT + 1 }, (_, i) => `1.1.1.1:443|r${i}`).join("\n")).ok, false);
  assert.equal("error" in (splitRuleTargetLine("2001:db8::1:443") || {}), true);
  assert.equal(parseFluxRuleTransferLine("2001:db8::1:443|bad").ok, false);
  assert.equal(parseFluxRuleTransferLine("1.1.1.1:443|bad|70000").ok, false);
  assert.equal(isValidRuleTargetHost("999.999.1.1"), false); assert.equal(isValidRuleTargetHost("bad host;rm -rf"), false);
  assert.equal(formatAddressWithPort("2001:db8::1", 443), "[2001:db8::1]:443");
  const policy = getHostPortPolicyView({ portRangeStart: 10000, portRangeEnd: 10010, portAllowlist: "443,8443" });
  assert.equal(isPortInHostPolicy(10005, policy), true); assert.equal(isPortInHostPolicy(443, policy), true); assert.equal(isPortInHostPolicy(22, policy), false);
  assert.ok(parseRemoteAddressesInput(Array.from({ length: 22 }, (_, i) => `1.1.1.${i + 1}:443`).join("\n")).error);
});

test("quota/rule-limit enforcement states and cross-account dashboard cache isolation", () => withDom(async (win) => {
  assert.deepEqual(buildUserRuleLimitBadges({ maxRules: 0, maxPorts: 0, maxConnections: 0, maxIPs: 0 }, (s) => s, () => "unlimited"), []);
  assert.equal(buildUserRuleLimitBadges({ maxRules: 10, maxPorts: 20, maxConnections: 100, maxIPs: 5, gostRateLimitIn: 50 }, (s, v) => (v ? s.replace("{0}", String(v[0])) : s), () => "50 Mbps").length, 5);

  const excl = { isOnline: true, trafficLimit: 100, trafficFailoverEnabled: true, trafficFailoverExcluded: true };
  assert.equal(resolveForwardRuleVisualStatus({ ruleEnabled: true, resourceAccessAllowed: false, groupEnabled: true, groupConfigStatus: "available" }).state, "error");
  assert.equal(resolveForwardRuleVisualStatus({ ruleEnabled: false, groupEnabled: true, groupConfigStatus: "available" }).state, "disabled");
  assert.equal(resolveTunnelOperationalStatus({ isEnabled: true, entryHosts: [{ isOnline: false }], exitHosts: [{ isOnline: true }] }).state, "offline");
  assert.equal(resolveTunnelOperationalStatus({ isEnabled: true, entryHosts: [excl], exitHosts: [{ isOnline: true }] }).state, "offline");
  assert.equal(resolveTunnelOperationalStatus({ isEnabled: true, entryHosts: [{ isOnline: true }], exitHosts: [excl, { isOnline: true }] }).state, "degraded");
  assert.equal(resolvePortForwardOperationalStatus({ isEnabled: true, entryHosts: [] }).state, "offline");
  assert.equal(resolvePortForwardOperationalStatus({ isEnabled: true, entryHosts: [excl as any] }).state, "online");

  const qc = new QueryClient(), handle = installDashboardCache(qc, () => "https://panel.example.com");
  const scopeA = dashboardCacheScope("https://panel.example.com", { id: 1, username: "alice", role: "user" });
  const scopeB = dashboardCacheScope("https://panel.example.com", { id: 2, username: "bob", role: "admin" });
  assert.notEqual(scopeA, scopeB);
  win.localStorage.setItem(`justforward.dashboard.v1:${scopeA}`, "{broken json"); assert.deepEqual(readDashboardSnapshot(scopeA), []);
  win.localStorage.setItem("justforward.branding.v1:https://panel.example.com", "not-json"); assert.equal(readSiteBranding("https://panel.example.com", false).siteTitle, "JustForward");
  handle.dispose();
}));

test("reduced-motion policy and Dialog / ConfirmDialog Escape dismissal safety", () => withDom(async (win) => {
  let motionValue = true;
  function Probe() { motionValue = useMotionEnabled(); return <span>{String(motionValue)}</span>; }
  const v1 = await renderDom(win, <MotionPolicy><Probe /></MotionPolicy>);
  assert.equal(motionValue, false); await v1.unmount();

  const { Dialog, DialogContent, DialogTitle } = await import("@/components/ui/dialog");
  const { ConfirmDialogProvider, useConfirmDialog } = await import("@/components/ui/confirm-dialog");
  let openState = true;
  const overlay = win.document.getElementById("justforward-overlay-root")! as unknown as HTMLElement;
  const v2 = await renderDom(win, <KumoPortalProvider container={overlay}><Dialog open={openState} onOpenChange={(o) => { openState = o; }}><DialogContent><DialogTitle>Safety Modal</DialogTitle><button type="button">Inside</button></DialogContent></Dialog></KumoPortalProvider>);
  assert.ok(win.document.body.dataset.dialogScrollLock); assert.ok(overlay.textContent?.includes("Safety Modal"));
  await act(async () => {
    win.document.dispatchEvent(new win.KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));
    overlay.dispatchEvent(new win.KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }) as unknown as Event);
  });
  await act(async () => { await new Promise((r) => setTimeout(r, 10)); });
  assert.equal(openState, false);

  let confirmFn!: ReturnType<typeof useConfirmDialog>, resolved: boolean | null = null;
  function ConfirmTrigger() { confirmFn = useConfirmDialog(); return null; }
  await v2.rerender(<KumoPortalProvider container={overlay}><ConfirmDialogProvider><ConfirmTrigger /></ConfirmDialogProvider></KumoPortalProvider>);
  await act(async () => { void confirmFn({ title: "Delete?", description: "Irreversible" }).then((v) => { resolved = v; }); });
  const cancelBtn = Array.from(overlay.querySelectorAll("button")).find((b) => (b.textContent || "").includes("取消") || (b.textContent || "").includes("Cancel"));
  assert.ok(cancelBtn); await act(async () => { cancelBtn!.click(); }); await act(async () => { await new Promise((r) => setTimeout(r, 10)); });
  assert.equal(resolved, false); await v2.unmount();

  delete win.document.body.dataset.dialogMotionLock; delete win.document.body.dataset.dialogMotionLockUntil; delete win.document.body.dataset.dialogScrollLock;
  const origSetTimeout = win.setTimeout; let spawnedTimers = 0;
  (win as any).setTimeout = ((...args: Parameters<typeof setTimeout>) => { spawnedTimers += 1; return origSetTimeout.apply(win, args); }) as typeof win.setTimeout;
  try {
    const v3 = await renderDom(win, <KumoPortalProvider container={overlay}><Dialog open={false}><DialogContent><DialogTitle>Closed</DialogTitle></DialogContent></Dialog></KumoPortalProvider>);
    spawnedTimers = 0; await v3.unmount();
    assert.equal(spawnedTimers, 0); assert.equal(win.document.body.dataset.dialogMotionLockUntil, undefined);
  } finally { win.setTimeout = origSetTimeout; }
}, true));

test("auth session polling policy, login notice precedence, and trailing-slash route resolution", () => {
  assert.equal(retryAuthCheck({ state: { status: "success", data: { id: 1 }, error: null, errorUpdateCount: 0 } }), AUTH_SESSION_CHECK_INTERVAL_MS);
  assert.equal(retryAuthCheck({ state: { status: "success", data: null, error: null, errorUpdateCount: 0 } }), false);
  assert.equal(retryAuthCheck({ state: { status: "error", data: undefined, error: { message: SESSION_REPLACED_ERR_MSG }, errorUpdateCount: 1 } }), false);
  assert.ok(Number(retryAuthCheck({ state: { status: "error", data: undefined, error: { message: "503" }, errorUpdateCount: 1 } })) >= 5_000);
  assert.equal(pickLoginNotice(null, SESSION_REPLACED_ERR_MSG), SESSION_REPLACED_ERR_MSG);
  assert.equal(pickLoginNotice(SESSION_REPLACED_ERR_MSG, UNAUTHED_ERR_MSG), SESSION_REPLACED_ERR_MSG);
  assert.equal(pickLoginNotice(ACCOUNT_DISABLED_ERR_MSG, UNAUTHED_ERR_MSG), ACCOUNT_DISABLED_ERR_MSG);
  assert.equal(pickLoginNotice(SESSION_EXPIRED_NOTICE, SESSION_REPLACED_ERR_MSG), SESSION_REPLACED_ERR_MSG);
  assert.equal(pickLoginNotice(null, UNAUTHED_ERR_MSG), SESSION_EXPIRED_NOTICE);
  assert.equal(pickLoginNotice(null, "unrelated error"), null);
  assert.equal(resolveClientRoute("/hosts/")?.page, "Hosts"); assert.equal(resolveClientRoute("/rules/?tab=local")?.page, "Rules");
  assert.equal(resolveClientRoute("/")?.page, "Home"); assert.equal(resolveClientRoute("/nonexistent"), undefined);
});

test("corrupt, primitive, oversized, and SecurityError storage states fail safely without throwing", () => withDom(async (win) => {
  win.localStorage.setItem("justforward.hosts.metrics.42", JSON.stringify([null, 123, "bad", [1, 2], { cpuUsage: 37 }]));
  assert.deepEqual(readCachedHostMetrics(42), [{ cpuUsage: 37 }]);
  win.localStorage.setItem("justforward.hosts.metrics.43", "{broken"); assert.deepEqual(readCachedHostMetrics(43), []);
  win.localStorage.setItem("justforward.hosts.metrics.44", "null"); assert.deepEqual(readCachedHostMetrics(44), []);
  for (const [uid, raw] of [["u-prim", "12345"], ["u-arr", '["bad"]'], ["u-huge", `{"entries":{"1":{"state":"running","title":"${"x".repeat(520_000)}","updatedAt":1700000000000}}}`]]) {
    clearRuleStatusSnapshots(uid); win.localStorage.setItem(`${RULE_STATUS_CACHE_STORAGE_PREFIX}zh-CN.${uid}`, raw);
    assert.equal(readRuleStatusSnapshots(uid).size, 0); clearRuleStatusSnapshots(uid);
  }
  for (const raw of ["null", "{bad"]) {
    win.sessionStorage.setItem("justforward.sidebar.presentation.v1:https://panel.example.com", raw);
    assert.deepEqual(readSidebarPresentation("1:admin", "https://panel.example.com"), []);
  }
}));

test("Wave 6 client bounds and worst-case null/NaN resilience (ruleProbeCache, tunnelDisplay, ruleTaskTracker)", () => withDom(() => {
  resetRuleProbeCache();
  const now = Date.now();
  try {
    for (let u = 1; u <= 12; u += 1) updateRuleProbeCache(u, new Map([[u * 10, { latestLatencyMs: 25, latestLatencyAt: now }]]));
    assert.equal(buildStableRuleProbeMap(1, [10], new Map(), now).size, 0);
    assert.equal(buildStableRuleProbeMap(12, [120], new Map(), now).get(120)?.latestLatencyMs, 25);
    clearRuleProbeCache(12, [120]); assert.equal(buildStableRuleProbeMap(12, [120], new Map(), now).size, 0);
  } finally { resetRuleProbeCache(); }

  assert.equal(tunnelEndpointName(null, "entry", [null, undefined]), "-");
  assert.equal(tunnelEndpointName({ entryHostId: undefined, exitHostId: null }, "entry", [null]), "-");
  assert.equal(tunnelEndpointName({ entryHostId: Number.NaN }, "entry", undefined), "-");
  assert.equal(tunnelHopHostName({ hopHosts: [null] }, Number.NaN, [null]), "-");
  assert.equal(tunnelHopHostName(undefined, 0, undefined), "-");
  assert.equal(getTunnelCardRouteSummary({ entryHostId: null, exitHostId: undefined }, [null]), "- → -");

  configureRuleTasks(777);
  for (let i = 1; i <= 22; i += 1) registerRuleTask(777, "inst-1", { id: `00000000-0000-4000-8000-${String(i).padStart(12, "0")}`, title: `Task ${i}`, state: i <= 20 ? "running" : "completed", total: 1, completed: i <= 20 ? 0 : 1, succeeded: i <= 20 ? 0 : 1, failed: 0, skipped: 0, cancelled: 0, createdAt: now, updatedAt: now, finishedAt: i <= 20 ? null : now } as any);
  const snap = ruleTaskTracker.snapshot();
  assert.equal(snap.length, 20); assert.equal(snap.every((r) => !r.task.finishedAt), true);
}));

test("Wave 7 client i18n inline locale hint tolerates null and corrupt JSON safely", () => withDom(async (win) => {
  const script = win.document.createElement("script"); script.id = "justforward-locale"; script.type = "application/json";
  win.document.head.appendChild(script);
  for (const raw of ["null", "{corrupt-json"]) { script.textContent = raw; await initializeLanguage(""); }
  script.remove();
}));

test("Wave 9 client usePageVisible cleans up visibilitychange listeners and responds to hidden/visible transitions", () => withDom(async (win) => {
  let added = 0, removed = 0, vis = false;
  const origAdd = win.document.addEventListener.bind(win.document) as (...args: any[]) => void, origRem = win.document.removeEventListener.bind(win.document) as (...args: any[]) => void;
  (win.document as any).addEventListener = (type: string, fn: any, opts?: any) => { if (type === "visibilitychange") added += 1; return origAdd(type, fn, opts); };
  (win.document as any).removeEventListener = (type: string, fn: any, opts?: any) => { if (type === "visibilitychange") removed += 1; return origRem(type, fn, opts); };
  function Probe() { vis = usePageVisible(); return <span>{vis ? "vis" : "hid"}</span>; }
  const v = await renderDom(win, <Probe />);
  assert.equal(vis, true); assert.ok(added >= 1);
  Object.defineProperty(win.document, "visibilityState", { configurable: true, value: "hidden" });
  await act(async () => { win.document.dispatchEvent(new win.Event("visibilitychange")); }); assert.equal(vis, false);
  Object.defineProperty(win.document, "visibilityState", { configurable: true, value: "visible" });
  await act(async () => { win.document.dispatchEvent(new win.Event("visibilitychange")); }); assert.equal(vis, true);
  await v.unmount(); assert.equal(removed, added);
}));

test("Wave 10 client useLatencyHistoryDays pauses 30s interval while hidden and cleans up on unmount", () => withDom(async (win) => {
  const { useLatencyHistoryDays } = await import("@/components/LatencyHistoryDays");
  const origSet = globalThis.setInterval, origClr = globalThis.clearInterval, active = new Set<any>();
  (globalThis as any).setInterval = (fn: any, ms?: any, ...args: any[]) => { const id = origSet(fn, ms, ...args); active.add(id); return id; };
  (globalThis as any).clearInterval = (id: any) => { active.delete(id); return origClr(id); };
  function Probe({ open }: { open: boolean }) { return <span>{useLatencyHistoryDays(24, open, 30_000).label}</span>; }
  const v = await renderDom(win, <Probe open />);
  try {
    assert.equal(active.size, 1);
    Object.defineProperty(win.document, "visibilityState", { configurable: true, value: "hidden" });
    await act(async () => { win.document.dispatchEvent(new win.Event("visibilitychange")); }); assert.equal(active.size, 0);
    Object.defineProperty(win.document, "visibilityState", { configurable: true, value: "visible" });
    await act(async () => { win.document.dispatchEvent(new win.Event("visibilitychange")); }); assert.equal(active.size, 1);
    await v.unmount(); assert.equal(active.size, 0);
  } finally { for (const id of active) origClr(id); (globalThis as any).setInterval = origSet; (globalThis as any).clearInterval = origClr; }
}));

test("safety: Wave 17 panelUpgrade timer bounds/early-expiry, manualProbe pre-aborted guard, and ruleStatusCache scope bounds", async () => {
  const { startPanelUpgradeRefresh } = await import("@/lib/panelUpgrade");
  const { fetchManualProbe } = await import("@/lib/queryPolicy");
  const { readRuleStatusSnapshot, writeRuleStatusSnapshot } = await import("@/lib/ruleStatusCache");

  let intervals = 0, timeouts = 0, lastDelay = -1, refreshed = 0;
  const fakeTimers = { setInterval: () => { intervals += 1; return 1; }, clearInterval: () => undefined, setTimeout: (_cb: unknown, ms?: number) => { timeouts += 1; lastDelay = Number(ms); return 2; }, clearTimeout: () => undefined } as unknown as Parameters<typeof startPanelUpgradeRefresh>[1]["timers"];
  startPanelUpgradeRefresh(1_000, { now: () => 2_000, timers: fakeTimers, onCountdown: () => undefined, onRefresh: () => { refreshed += 1; } });
  assert.equal(refreshed, 1); assert.equal(intervals, 0); assert.equal(timeouts, 0);
  const h = startPanelUpgradeRefresh(9_000_000_000, { now: () => 1_000, timers: fakeTimers, onCountdown: () => undefined, onRefresh: () => undefined });
  assert.equal(lastDelay, 2_147_483_647); h.dispose();

  const ac = new AbortController(); ac.abort(new Error("cancelled-before-fetch"));
  let sawAborted = false;
  await assert.rejects(() => fetchManualProbe(async (_input, init) => { sawAborted = Boolean(init?.signal?.aborted); throw new Error("aborted"); }, "https://example.invalid/probe", { signal: ac.signal }, Number.NaN), /aborted/);
  assert.equal(sawAborted, true);

  for (let u = 1; u <= 20; u += 1) writeRuleStatusSnapshot(`w17-user-${u}`, u, { state: "running", title: "ok", updatedAt: Date.now() });
  assert.equal(readRuleStatusSnapshot("w17-user-20", 20)?.state, "running");
  assert.equal(readRuleStatusSnapshot("w17-user-1", 1), null);
});

test("safety: Rules getHostEntryAddresses never coerces null ipv6/ipv4 into literal 'null'", async () => {
  const { getHostEntryAddresses } = await import("@/pages/Rules");
  const v4Only = getHostEntryAddresses({ ip: "198.51.100.10", ipv4: "198.51.100.10", ipv6: null, entryIp: null });
  assert.deepEqual(v4Only, [{ label: "IPv4", value: "198.51.100.10" }]);
  const v6Only = getHostEntryAddresses({ ip: "2001:db8::10", ipv4: null, ipv6: "2001:db8::10", entryIp: null });
  assert.deepEqual(v6Only, [{ label: "IPv6", value: "2001:db8::10" }]);
  const dual = getHostEntryAddresses({ ip: "198.51.100.10", ipv4: "198.51.100.10", ipv6: "2001:db8::10", entryIp: null });
  assert.deepEqual(dual, [{ label: "IPv4", value: "198.51.100.10" }, { label: "IPv6", value: "2001:db8::10" }]);
  const entryOnly = getHostEntryAddresses({ ip: "198.51.100.10", ipv4: null, ipv6: null, entryIp: "198.51.100.20" });
  assert.deepEqual(entryOnly, [{ label: "入口", value: "198.51.100.20" }]);
  for (const list of [v4Only, v6Only, dual, entryOnly]) {
    for (const item of list) {
      assert.notEqual(item.value, "null");
      assert.notEqual(item.value, "undefined");
    }
  }
});
