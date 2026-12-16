import assert from "node:assert/strict";
import { test } from "node:test";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { Window } from "happy-dom";
import { QueryClient } from "@tanstack/react-query";
import { assessPanelBackendUrl, sanitizeExternalHttpUrl, sanitizeInternalRedirectPath } from "@/lib/panelBackendUrlWarning";
import { getPanelChangelogUrl } from "@/lib/panelUpgrade";
import { normalizeSiteBranding, readSiteBranding } from "@/lib/siteBranding";
import { avatarSrc } from "@/lib/avatar";
import { copyTextToClipboard } from "@/lib/clipboard";
import { downloadTextFile, MAX_DATA_URL_FALLBACK_LENGTH, sanitizeDownloadFilename } from "@/lib/fileDownload";
import { getHostPortPolicyView, isPortInHostPolicy, validatePortRangeInputs } from "@/lib/portRange";
import { parseManualRuleImportLine, parseRuleImportPorts, RULE_IMPORT_PORT_TEXT_MAX_LENGTH } from "@/lib/ruleTransfer";
import { formatAddressWithPort, isValidRuleTargetHost, splitRuleTargetLine } from "@/lib/ruleTargetAddress";
import { parseRemoteAddressesInput } from "@/lib/rulePageHelpers";
import { buildUserRuleLimitBadges } from "@/lib/userRuleLimits";
import { resolveForwardRuleVisualStatus } from "@/lib/forwardRuleStatus";
import { resolvePortForwardOperationalStatus, resolveTunnelOperationalStatus } from "@/lib/operationalStatus";
import { dashboardCacheScope, installDashboardCache, readDashboardSnapshot } from "@/lib/dashboardCache";
import { readCachedHostMetrics } from "@/components/hosts/hostDisplay";
import { clearRuleStatusSnapshots, readRuleStatusSnapshots, RULE_STATUS_CACHE_STORAGE_PREFIX } from "@/lib/ruleStatusCache";
import { readSidebarPresentation } from "@/lib/sidebarPresentation";
import { buildStableRuleProbeMap, clearRuleProbeCache, resetRuleProbeCache, updateRuleProbeCache } from "@/lib/ruleProbeCache";
import { getTunnelCardRouteSummary, tunnelEndpointName, tunnelHopHostName } from "@/lib/tunnelDisplay";
import { configureRuleTasks, registerRuleTask, ruleTaskTracker } from "@/lib/ruleTaskTracker";
import { createSidebarScrollMemory } from "@/lib/sidebarScroll";
import { initializeLanguage } from "@/i18n";
import { usePageVisible } from "@/hooks/usePageVisible";
import { AUTH_SESSION_CHECK_INTERVAL_MS, pickLoginNotice, retryAuthCheck, SESSION_EXPIRED_NOTICE } from "@/lib/queryPolicy";
import { ACCOUNT_DISABLED_ERR_MSG, SESSION_REPLACED_ERR_MSG, UNAUTHED_ERR_MSG } from "@shared/const";
import { resolveClientRoute } from "@shared/clientRoutes";
import MotionPolicy, { useMotionEnabled } from "@/components/MotionPolicy";
import { KumoPortalProvider } from "@cloudflare/kumo/utils";

async function withDom<T>(fn: (win: Window) => Promise<T> | T, reducedMotion = false): Promise<T> {
  const win = new Window({ url: "https://panel.example.com/" });
  const prevAct = (globalThis as any).IS_REACT_ACT_ENVIRONMENT;
  const saved = new Map<string, PropertyDescriptor | undefined>();
  const mmListeners = new Set<() => void>();
  let reduced = reducedMotion;
  (win as any).matchMedia = (q: string) => ({
    matches: q.includes("prefers-reduced-motion") ? reduced : false,
    media: q,
    addEventListener: (_: string, fn2: () => void) => mmListeners.add(fn2),
    removeEventListener: (_: string, fn2: () => void) => mmListeners.delete(fn2),
  });
  (win as any).__setReducedMotion = (next: boolean) => { reduced = next; mmListeners.forEach((l) => l()); };
  const keys = ["window", "document", "navigator", "localStorage", "sessionStorage", "HTMLElement", "HTMLTextAreaElement", "Element", "Node", "Event", "KeyboardEvent", "MouseEvent", "MutationObserver", "ResizeObserver", "ShadowRoot", "DocumentFragment", "getComputedStyle", "requestAnimationFrame", "cancelAnimationFrame"] as const;
  for (const k of keys) {
    saved.set(k, Object.getOwnPropertyDescriptor(globalThis, k));
    const val = k === "ResizeObserver" ? class { observe() {} unobserve() {} disconnect() {} } : k === "requestAnimationFrame" ? (cb: FrameRequestCallback) => setTimeout(() => cb(Date.now()), 0) : k === "cancelAnimationFrame" ? (id: number) => clearTimeout(id) : (win as any)[k];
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

test("untrusted URL, redirect, branding, avatar, and changelog XSS vectors are rejected", () => {
  for (const bad of [
    "javascript:alert(1)",
    "JAVASCRIPT:alert(document.cookie)",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
    "file:///etc/passwd",
    "https://evil.com/\r\nSet-Cookie:a=b",
    "",
    "not a url",
  ]) {
    assert.equal(sanitizeExternalHttpUrl(bad), null, `must reject external URL: ${bad}`);
    assert.equal(getPanelChangelogUrl("0.0.7", bad), "https://github.com/retvyn/JustForward/releases/tag/v0.0.7");
    assert.equal(getPanelChangelogUrl("0.0.7", null, { enabled: true, url: bad }), "https://github.com/retvyn/JustForward/releases/tag/v0.0.7");
  }
  assert.equal(sanitizeExternalHttpUrl("https://github.com/retvyn/JustForward/releases/tag/v0.0.7"), "https://github.com/retvyn/JustForward/releases/tag/v0.0.7");
  assert.equal(
    getPanelChangelogUrl("0.1.0", null, { enabled: true, url: "https://mirror.example.com/" }),
    "https://mirror.example.com/https://github.com/retvyn/JustForward/releases/tag/v0.1.0",
  );
  assert.equal(
    getPanelChangelogUrl("0.1.0", null, { enabled: false, url: "https://mirror.example.com/" }),
    "https://github.com/retvyn/JustForward/releases/tag/v0.1.0",
  );

  for (const badRedirect of ["//evil.com/phish", "/\\evil.com", "https://evil.com", "javascript:alert(1)", "/ok\nSet-Cookie:x=1", ""]) {
    assert.equal(sanitizeInternalRedirectPath(badRedirect, "/login"), "/login", `must reject open redirect: ${badRedirect}`);
  }
  assert.equal(sanitizeInternalRedirectPath("/rules?tab=tunnel", "/login"), "/rules?tab=tunnel");

  for (const badLogo of ["javascript:alert(1)", "data:text/html,<svg onload=alert(1)>", "data:image/svg+xml;base64,PHN2Zy8+", `data:image/png;base64,${"A".repeat(200_000)}`]) {
    assert.equal(normalizeSiteBranding({ siteTitle: "Test", siteLogoDataUrl: badLogo }).siteLogoDataUrl, "", `must reject unsafe logo: ${badLogo.slice(0, 40)}`);
    assert.equal(avatarSrc(badLogo, "u1").startsWith("data:image/svg+xml"), true, "unsafe avatar falls back to deterministic identicon");
    assert.notEqual(avatarSrc(badLogo, "u1"), badLogo);
  }
});

test("download sanitization neutralizes path traversal, executable MIMEs, and cleans up DOM/blob URLs", () => {
  assert.equal(sanitizeDownloadFilename("../../etc/passwd\x00.txt"), ".._.._etc_passwd_.txt");
  assert.equal(sanitizeDownloadFilename("   ...  "), "justforward-download.txt");
  assert.equal(sanitizeDownloadFilename("<script>alert(1)</script>.json").includes("<"), false);

  const links: Array<{ href: string; download: string; rel: string; removed: boolean; clicked: boolean }> = [];
  const revoked: string[] = [];
  const tasks: Array<() => void> = [];
  const makeRuntime = (failBlob: boolean) => ({
    createBlob: (c: string, m: string) => { if (failBlob) throw new Error("no blob"); return { c, m }; },
    createObjectUrl: () => "blob:https://panel.example.com/123",
    revokeObjectUrl: (u: string) => { revoked.push(u); },
    createLink: () => {
      const rec = { href: "", download: "", rel: "", style: { display: "" }, removed: false, clicked: false, click() { rec.clicked = true; } };
      links.push(rec);
      return rec;
    },
    appendLink: () => {},
    removeLink: (l: any) => { l.removed = true; },
    schedule: (cb: () => void) => { tasks.push(cb); return 1; },
  });

  // Blob path revokes object URL and removes anchor
  assert.equal(downloadTextFile("rules.json", '{"a":1}', "application/json", makeRuntime(false)), "blob");
  assert.equal(links[0].rel, "noopener");
  assert.equal(links[0].clicked, true);
  tasks.forEach((fn) => fn());
  assert.equal(links[0].removed, true);
  assert.deepEqual(revoked, ["blob:https://panel.example.com/123"]);

  // Data URL fallback downgrades executable HTML/SVG/JS MIME types to application/octet-stream
  for (const evilMime of ["text/html", "image/svg+xml", "application/xhtml+xml", "text/javascript", "application/javascript"]) {
    const idx = links.length;
    assert.equal(downloadTextFile("x.html", "<script>alert(1)</script>", evilMime, makeRuntime(true)), "data");
    assert.ok(links[idx].href.startsWith("data:application/octet-stream,"), `must downgrade dangerous MIME ${evilMime}`);
  }

  // Oversized data URL fallback rejected
  assert.throws(() => downloadTextFile("big.txt", "x".repeat(MAX_DATA_URL_FALLBACK_LENGTH + 1), "text/plain", makeRuntime(true)));
});

test("clipboard fallback preserves dialog focus and never leaks temporary textarea", () => withDom(async (win) => {
  const dlg = win.document.createElement("div");
  dlg.setAttribute("role", "dialog");
  dlg.setAttribute("data-state", "open");
  const btn = win.document.createElement("button");
  dlg.appendChild(btn);
  win.document.body.appendChild(dlg);
  btn.focus();
  (win.document as any).execCommand = () => true;

  const ok = await copyTextToClipboard("secret-token-value");
  assert.equal(ok, true);
  assert.equal(win.document.querySelectorAll("textarea").length, 0, "temporary textarea must be cleaned up");
  assert.equal(win.document.activeElement, btn, "dialog focus must be restored after copy");
  assert.equal(await copyTextToClipboard(""), false);
}));

test("backend panel URL assessment catches loopback, private/CGNAT/link-local, and malformed URLs", () => {
  for (const url of ["http://localhost:54322", "http://sub.localhost:54322", "http://127.0.0.1:54322", "http://[::1]:54322", "http://0.0.0.0:54322", "http://[::ffff:127.0.0.1]:54322"]) {
    assert.equal(assessPanelBackendUrl(url).level, "loopback", url);
  }
  for (const url of ["http://10.0.0.5:54322", "http://172.16.4.2:54322", "http://192.168.1.10:54322", "http://100.64.0.1:54322", "http://169.254.1.1:54322", "http://[fe80::1]:54322", "http://[fd12::1]:54322"]) {
    assert.equal(assessPanelBackendUrl(url).level, "private", url);
  }
  for (const url of ["", "javascript:alert(1)", "ftp://1.2.3.4", "not-a-url"]) {
    assert.equal(assessPanelBackendUrl(url).level, "missing", url);
  }
  assert.equal(assessPanelBackendUrl("https://panel.example.com:54322").level, "ok");
  assert.equal(assessPanelBackendUrl("http://203.0.113.10:54322").level, "ok");
});

test("port-range, target-address, and remote-address validation enforce strict bounds", () => {
  assert.equal(validatePortRangeInputs("0", "100").ok, false);
  assert.equal(validatePortRangeInputs("100", "65536").ok, false);
  assert.equal(validatePortRangeInputs("200", "100").ok, false);
  assert.equal(validatePortRangeInputs("100", "").ok, false);
  assert.deepEqual(validatePortRangeInputs("10000", "20000"), { ok: true, start: 10000, end: 20000 });

  assert.equal(parseRuleImportPorts("10000-10005,10005-10010").ok, false, "overlapping port ranges rejected");
  assert.equal(parseRuleImportPorts("a".repeat(RULE_IMPORT_PORT_TEXT_MAX_LENGTH + 1)).ok, false, "oversized port string rejected");

  // Unbracketed IPv6 and malformed hosts rejected
  assert.equal("error" in (splitRuleTargetLine("2001:db8::1:443") || {}), true);
  assert.equal("error" in parseManualRuleImportLine("2001:db8::1:443"), true);
  assert.equal(isValidRuleTargetHost("999.999.1.1"), false);
  assert.equal(isValidRuleTargetHost("bad host;rm -rf"), false);
  assert.equal(formatAddressWithPort("2001:db8::1", 443), "[2001:db8::1]:443");

  const policy = getHostPortPolicyView({ portRangeStart: 10000, portRangeEnd: 10010, portAllowlist: "443,8443" });
  assert.equal(isPortInHostPolicy(10005, policy), true);
  assert.equal(isPortInHostPolicy(443, policy), true);
  assert.equal(isPortInHostPolicy(22, policy), false);

  const tooMany = Array.from({ length: 22 }, (_, i) => `1.1.1.${i + 1}:443`).join("\n");
  assert.ok(parseRemoteAddressesInput(tooMany).error, "more than 21 targets must be rejected");
});

test("quota/rule-limit enforcement states and cross-account dashboard cache isolation", () => withDom(async (win) => {
  assert.deepEqual(buildUserRuleLimitBadges({ maxRules: 0, maxPorts: 0, maxConnections: 0, maxIPs: 0 }, (s) => s, () => "unlimited"), []);
  const badges = buildUserRuleLimitBadges({ maxRules: 10, maxPorts: 20, maxConnections: 100, maxIPs: 5, gostRateLimitIn: 50 }, (s, v) => v ? s.replace("{0}", String(v[0])) : s, () => "50 Mbps");
  assert.equal(badges.length, 5);

  const revoked = resolveForwardRuleVisualStatus({ ruleEnabled: true, resourceAccessAllowed: false, groupEnabled: true, groupConfigStatus: "available" });
  assert.equal(revoked.state, "error");
  const disabled = resolveForwardRuleVisualStatus({ ruleEnabled: false, groupEnabled: true, groupConfigStatus: "available" });
  assert.equal(disabled.state, "disabled");
  assert.equal(resolveTunnelOperationalStatus({ isEnabled: true, entryHosts: [{ isOnline: false }], exitHosts: [{ isOnline: true }] }).state, "offline");
  assert.equal(resolveTunnelOperationalStatus({
    isEnabled: true,
    entryHosts: [{ isOnline: true, trafficLimit: 100, trafficFailoverEnabled: true, trafficFailoverExcluded: true }],
    exitHosts: [{ isOnline: true }],
  }).state, "offline");
  assert.equal(resolveTunnelOperationalStatus({
    isEnabled: true,
    entryHosts: [{ isOnline: true }],
    exitHosts: [{ isOnline: true, trafficLimit: 100, trafficFailoverEnabled: true, trafficFailoverExcluded: true }, { isOnline: true }],
  }).state, "degraded");
  assert.equal(resolvePortForwardOperationalStatus({ isEnabled: true, entryHosts: [] }).state, "offline");
  assert.equal(resolvePortForwardOperationalStatus({
    isEnabled: true,
    entryHosts: [{ isOnline: true, trafficLimit: 100, trafficFailoverEnabled: true, trafficFailoverExcluded: true } as any],
  }).state, "online");

  // Dashboard cache isolates accounts and rejects corrupted/oversized storage
  const qc = new QueryClient();
  const handle = installDashboardCache(qc, () => "https://panel.example.com");
  const scopeA = dashboardCacheScope("https://panel.example.com", { id: 1, username: "alice", role: "user" });
  const scopeB = dashboardCacheScope("https://panel.example.com", { id: 2, username: "bob", role: "admin" });
  assert.notEqual(scopeA, scopeB);
  win.localStorage.setItem(`justforward.dashboard.v1:${scopeA}`, "{broken json");
  assert.deepEqual(readDashboardSnapshot(scopeA), []);
  win.localStorage.setItem("justforward.branding.v1:https://panel.example.com", "not-json");
  assert.equal(readSiteBranding("https://panel.example.com", false).siteTitle, "JustForward");
  handle.dispose();
}));

test("reduced-motion policy and Dialog / ConfirmDialog Escape dismissal safety", () => withDom(async (win) => {
  let motionValue = true;
  function Probe() { motionValue = useMotionEnabled(); return <span>{String(motionValue)}</span>; }
  const c1 = win.document.createElement("div");
  win.document.body.appendChild(c1);
  const r1 = createRoot(c1 as unknown as Element);
  await act(async () => { r1.render(<MotionPolicy><Probe /></MotionPolicy>); });
  assert.equal(motionValue, false, "prefers-reduced-motion: reduce must disable JS chart/component motion");
  await act(async () => { r1.unmount(); });
  c1.remove();

  // Dynamically import Dialog & ConfirmDialog AFTER happy-dom globals are active so BaseUI detects DOM environment
  const { Dialog, DialogContent, DialogTitle } = await import("@/components/ui/dialog");
  const { ConfirmDialogProvider, useConfirmDialog } = await import("@/components/ui/confirm-dialog");

  // Dialog renders into overlay root, locks scroll on open, and closes on Escape / cancel
  let openState = true;
  const c2 = win.document.createElement("div");
  win.document.body.appendChild(c2);
  const r2 = createRoot(c2 as unknown as Element);
  const overlay = win.document.getElementById("justforward-overlay-root")! as unknown as HTMLElement;
  await act(async () => {
    r2.render(
      <KumoPortalProvider container={overlay}>
        <Dialog open={openState} onOpenChange={(o) => { openState = o; }}>
          <DialogContent><DialogTitle>Safety Modal</DialogTitle><button type="button">Inside</button></DialogContent>
        </Dialog>
      </KumoPortalProvider>,
    );
  });
  assert.ok(win.document.body.dataset.dialogScrollLock, "open modal dialog must acquire scroll lock");
  assert.ok(overlay.textContent?.includes("Safety Modal"), "dialog must portal into #justforward-overlay-root");
  await act(async () => {
    const ev = new win.KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true });
    win.document.dispatchEvent(ev);
    overlay.dispatchEvent(new win.KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }) as unknown as Event);
  });
  await act(async () => { await new Promise((r) => setTimeout(r, 10)); });
  assert.equal(openState, false, "pressing Escape must request Dialog dismissal via onOpenChange(false)");

  // ConfirmDialog resolves false when cancelled
  let confirmFn!: ReturnType<typeof useConfirmDialog>;
  function ConfirmTrigger() { confirmFn = useConfirmDialog(); return null; }
  await act(async () => {
    r2.render(<KumoPortalProvider container={overlay}><ConfirmDialogProvider><ConfirmTrigger /></ConfirmDialogProvider></KumoPortalProvider>);
  });
  let resolved: boolean | null = null;
  await act(async () => { void confirmFn({ title: "Delete?", description: "Irreversible" }).then((v) => { resolved = v; }); });
  const cancelBtn = Array.from(overlay.querySelectorAll("button")).find((b) => (b.textContent || "").includes("取消") || (b.textContent || "").includes("Cancel"));
  assert.ok(cancelBtn, "confirm dialog must render cancel button");
  await act(async () => { cancelBtn!.click(); });
  await act(async () => { await new Promise((r) => setTimeout(r, 10)); });
  assert.equal(resolved, false);
  await act(async () => { r2.unmount(); });
  c2.remove();

  // Unmounting a never-opened Dialog must NOT pollute dialogMotionLockUntil or leak a window.setTimeout.
  delete win.document.body.dataset.dialogMotionLock;
  delete win.document.body.dataset.dialogMotionLockUntil;
  delete win.document.body.dataset.dialogScrollLock;
  const origSetTimeout = win.setTimeout;
  let spawnedTimers = 0;
  (win as any).setTimeout = ((...args: Parameters<typeof setTimeout>) => {
    spawnedTimers += 1;
    return origSetTimeout.apply(win, args);
  }) as typeof win.setTimeout;
  try {
    const c3 = win.document.createElement("div");
    win.document.body.appendChild(c3);
    const r3 = createRoot(c3 as unknown as Element);
    await act(async () => {
      r3.render(
        <KumoPortalProvider container={overlay}>
          <Dialog open={false}><DialogContent><DialogTitle>Closed</DialogTitle></DialogContent></Dialog>
        </KumoPortalProvider>,
      );
    });
    spawnedTimers = 0;
    await act(async () => { r3.unmount(); });
    c3.remove();
    assert.equal(spawnedTimers, 0, "unmounting a closed Dialog must not spawn orphan motion unlock timers");
    assert.equal(win.document.body.dataset.dialogMotionLockUntil, undefined, "unmounting a closed Dialog must not set dialogMotionLockUntil");
  } finally {
    win.setTimeout = origSetTimeout;
  }
}, true));

test("auth session polling policy, login notice precedence, and trailing-slash route resolution", () => {
  // Active authenticated session polls periodically so idle pages detect cross-location kick-out; anonymous stays idle.
  assert.equal(retryAuthCheck({ state: { status: "success", data: { id: 1 }, error: null, errorUpdateCount: 0 } }), AUTH_SESSION_CHECK_INTERVAL_MS);
  assert.equal(retryAuthCheck({ state: { status: "success", data: null, error: null, errorUpdateCount: 0 } }), false);
  assert.equal(retryAuthCheck({ state: { status: "error", data: undefined, error: { message: SESSION_REPLACED_ERR_MSG }, errorUpdateCount: 1 } }), false);
  assert.ok(Number(retryAuthCheck({ state: { status: "error", data: undefined, error: { message: "503" }, errorUpdateCount: 1 } })) >= 5_000);

  // Concurrent UNAUTHED_ERR_MSG must never overwrite a more specific SESSION_REPLACED / ACCOUNT_DISABLED notice.
  assert.equal(pickLoginNotice(null, SESSION_REPLACED_ERR_MSG), SESSION_REPLACED_ERR_MSG);
  assert.equal(pickLoginNotice(SESSION_REPLACED_ERR_MSG, UNAUTHED_ERR_MSG), SESSION_REPLACED_ERR_MSG);
  assert.equal(pickLoginNotice(ACCOUNT_DISABLED_ERR_MSG, UNAUTHED_ERR_MSG), ACCOUNT_DISABLED_ERR_MSG);
  assert.equal(pickLoginNotice(SESSION_EXPIRED_NOTICE, SESSION_REPLACED_ERR_MSG), SESSION_REPLACED_ERR_MSG);
  assert.equal(pickLoginNotice(null, UNAUTHED_ERR_MSG), SESSION_EXPIRED_NOTICE);
  assert.equal(pickLoginNotice(null, "unrelated error"), null);

  // Trailing slashes resolve to canonical client routes.
  assert.equal(resolveClientRoute("/hosts/")?.page, "Hosts");
  assert.equal(resolveClientRoute("/rules/?tab=local")?.page, "Rules");
  assert.equal(resolveClientRoute("/")?.page, "Home");
  assert.equal(resolveClientRoute("/nonexistent"), undefined);
});

test("corrupt, primitive, oversized, and SecurityError storage states fail safely without throwing", () => withDom(async (win) => {
  // Corrupt host metrics arrays filter out null/primitive/nested-array entries cleanly.
  win.localStorage.setItem("justforward.hosts.metrics.42", JSON.stringify([null, 123, "bad", [1, 2], { cpuUsage: 37 }]));
  assert.deepEqual(readCachedHostMetrics(42), [{ cpuUsage: 37 }]);
  win.localStorage.setItem("justforward.hosts.metrics.43", "{broken");
  assert.deepEqual(readCachedHostMetrics(43), []);
  win.localStorage.setItem("justforward.hosts.metrics.44", "null");
  assert.deepEqual(readCachedHostMetrics(44), []);

  // Corrupt/primitive/oversized ruleStatusCache storage entries are safely ignored.
  clearRuleStatusSnapshots("u-prim");
  win.localStorage.setItem(`${RULE_STATUS_CACHE_STORAGE_PREFIX}zh-CN.u-prim`, "12345");
  assert.equal(readRuleStatusSnapshots("u-prim").size, 0);
  clearRuleStatusSnapshots("u-arr");
  win.localStorage.setItem(`${RULE_STATUS_CACHE_STORAGE_PREFIX}zh-CN.u-arr`, JSON.stringify(["bad"]));
  assert.equal(readRuleStatusSnapshots("u-arr").size, 0);
  clearRuleStatusSnapshots("u-huge");
  win.localStorage.setItem(`${RULE_STATUS_CACHE_STORAGE_PREFIX}zh-CN.u-huge`, `{"entries":{"1":{"state":"running","title":"${"x".repeat(520_000)}","updatedAt":1700000000000}}}`);
  assert.equal(readRuleStatusSnapshots("u-huge").size, 0);
  clearRuleStatusSnapshots("u-prim");
  clearRuleStatusSnapshots("u-arr");
  clearRuleStatusSnapshots("u-huge");

  // Corrupt sidebar presentation JSON fails closed to [].
  win.sessionStorage.setItem("justforward.sidebar.presentation.v1:https://panel.example.com", "null");
  assert.deepEqual(readSidebarPresentation("1:admin", "https://panel.example.com"), []);
  win.sessionStorage.setItem("justforward.sidebar.presentation.v1:https://panel.example.com", "{bad");
  assert.deepEqual(readSidebarPresentation("1:admin", "https://panel.example.com"), []);
}));

test("Wave 6 client bounds and worst-case null/NaN resilience (ruleProbeCache, tunnelDisplay, ruleTaskTracker, sidebarScroll)", () => withDom(() => {
  // 1. ruleProbeCache bounds users (<=8) and rules per user, and resets cleanly.
  resetRuleProbeCache();
  const now = Date.now();
  try {
    for (let u = 1; u <= 12; u += 1) {
      updateRuleProbeCache(u, new Map([[u * 10, { latestLatencyMs: 25, latestLatencyAt: now }]]));
    }
    // User 1 should have been evicted once >8 users populated the cache, while user 12 remains cached.
    assert.equal(buildStableRuleProbeMap(1, [10], new Map(), now).size, 0, "oldest user must be evicted past MAX_USERS");
    assert.equal(buildStableRuleProbeMap(12, [120], new Map(), now).get(120)?.latestLatencyMs, 25);

    clearRuleProbeCache(12, [120]);
    assert.equal(buildStableRuleProbeMap(12, [120], new Map(), now).size, 0);
  } finally {
    resetRuleProbeCache();
  }

  // 2. tunnelDisplay handles null/undefined/NaN tunnel & host records safely without throwing or rendering NaN.
  assert.equal(tunnelEndpointName(null, "entry", [null, undefined]), "-");
  assert.equal(tunnelEndpointName({ entryHostId: undefined, exitHostId: null }, "entry", [null]), "-");
  assert.equal(tunnelEndpointName({ entryHostId: Number.NaN }, "entry", undefined), "-");
  assert.equal(tunnelHopHostName({ hopHosts: [null] }, Number.NaN, [null]), "-");
  assert.equal(tunnelHopHostName(undefined, 0, undefined), "-");
  assert.equal(getTunnelCardRouteSummary({ entryHostId: null, exitHostId: undefined }, [null]), "- → -");

  // 3. ruleTaskTracker keeps exactly 20 pending tasks without JS slice(-0) duplication when >= 20 active tasks exist.
  configureRuleTasks(777);
  for (let i = 1; i <= 22; i += 1) {
    registerRuleTask(777, "inst-1", {
      id: `00000000-0000-4000-8000-${String(i).padStart(12, "0")}`,
      title: `Task ${i}`,
      state: i <= 20 ? "running" : "completed",
      total: 1, completed: i <= 20 ? 0 : 1, succeeded: i <= 20 ? 0 : 1, failed: 0, skipped: 0, cancelled: 0,
      createdAt: now, updatedAt: now, finishedAt: i <= 20 ? null : now,
    } as any);
  }
  const snap = ruleTaskTracker.snapshot();
  assert.equal(snap.length, 20);
  assert.equal(snap.every((r) => !r.task.finishedAt), true, "20 active pending tasks must not retain finished tasks via slice(-0)");

  // 4. sidebarScroll bounds remembered keys to 64 entries.
  const remember = createSidebarScrollMemory();
  for (let i = 1; i <= 70; i += 1) {
    const el = { scrollTop: i * 10 };
    const ctrl = remember(el, `k-${i}`);
    ctrl.interrupt();
  }
  const oldestEl = { scrollTop: 999 };
  remember(oldestEl, "k-1").restore();
  assert.equal(oldestEl.scrollTop, 0, "oldest scroll offset beyond 64-entry cap must be evicted");
  const newestEl = { scrollTop: 0 };
  remember(newestEl, "k-70").restore();
  assert.equal(newestEl.scrollTop, 700, "most recent scroll offset must be preserved");
}));

test("Wave 7 client i18n inline locale hint tolerates null and corrupt JSON safely", () => withDom(async (win) => {
  const script = win.document.createElement("script");
  script.id = "justforward-locale";
  script.type = "application/json";
  script.textContent = "null";
  win.document.head.appendChild(script);
  await initializeLanguage("");

  script.textContent = "{corrupt-json";
  await initializeLanguage("");
  script.remove();
}));

test("Wave 9 client usePageVisible cleans up visibilitychange listeners and responds to hidden/visible transitions", () => withDom(async (win) => {
  let added = 0, removed = 0;
  const origAdd = win.document.addEventListener.bind(win.document) as (...args: any[]) => void;
  const origRem = win.document.removeEventListener.bind(win.document) as (...args: any[]) => void;
  (win.document as any).addEventListener = (type: string, fn: any, opts?: any) => { if (type === "visibilitychange") added += 1; return origAdd(type, fn, opts); };
  (win.document as any).removeEventListener = (type: string, fn: any, opts?: any) => { if (type === "visibilitychange") removed += 1; return origRem(type, fn, opts); };

  let currentVisible = false;
  function Probe() {
    currentVisible = usePageVisible();
    return <span>{currentVisible ? "vis" : "hid"}</span>;
  }

  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  const root = createRoot(host as unknown as Element);
  try {
    await act(async () => { root.render(<Probe />); });
    assert.equal(currentVisible, true);
    assert.ok(added >= 1, "usePageVisible must subscribe to visibilitychange");

    Object.defineProperty(win.document, "visibilityState", { configurable: true, value: "hidden" });
    await act(async () => { win.document.dispatchEvent(new win.Event("visibilitychange")); });
    assert.equal(currentVisible, false, "usePageVisible must pause when tab becomes hidden");

    Object.defineProperty(win.document, "visibilityState", { configurable: true, value: "visible" });
    await act(async () => { win.document.dispatchEvent(new win.Event("visibilitychange")); });
    assert.equal(currentVisible, true, "usePageVisible must resume when tab returns visible");

    await act(async () => { root.unmount(); });
    assert.equal(removed, added, "usePageVisible must remove every visibilitychange listener on unmount");
  } finally {
    host.remove();
  }
}));

test("Wave 10 client useLatencyHistoryDays pauses 30s interval while hidden and cleans up on unmount", () => withDom(async (win) => {
  const { useLatencyHistoryDays } = await import("@/components/LatencyHistoryDays");
  const origSetInterval = globalThis.setInterval;
  const origClearInterval = globalThis.clearInterval;
  const activeTimers = new Set<any>();
  (globalThis as any).setInterval = (fn: any, ms?: any, ...args: any[]) => {
    const id = origSetInterval(fn, ms, ...args);
    activeTimers.add(id);
    return id;
  };
  (globalThis as any).clearInterval = (id: any) => {
    activeTimers.delete(id);
    return origClearInterval(id);
  };

  function Probe({ open }: { open: boolean }) {
    const h = useLatencyHistoryDays(24, open, 30_000);
    return <span>{h.label}</span>;
  }

  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  const root = createRoot(host as unknown as Element);
  try {
    await act(async () => { root.render(<Probe open={true} />); });
    assert.equal(activeTimers.size, 1, "open visible dialog must register 1 30s interval");

    Object.defineProperty(win.document, "visibilityState", { configurable: true, value: "hidden" });
    await act(async () => { win.document.dispatchEvent(new win.Event("visibilitychange")); });
    assert.equal(activeTimers.size, 0, "hiding tab must clear background 30s interval");

    Object.defineProperty(win.document, "visibilityState", { configurable: true, value: "visible" });
    await act(async () => { win.document.dispatchEvent(new win.Event("visibilitychange")); });
    assert.equal(activeTimers.size, 1, "returning visible must resume 30s interval");

    await act(async () => { root.unmount(); });
    assert.equal(activeTimers.size, 0, "unmounting must clear 30s interval");
  } finally {
    for (const id of activeTimers) origClearInterval(id);
    (globalThis as any).setInterval = origSetInterval;
    (globalThis as any).clearInterval = origClearInterval;
    host.remove();
  }
}));

test("safety: Wave 17 panelUpgrade timer bounds/early-expiry, manualProbe pre-aborted guard, and ruleStatusCache scope bounds", async () => {
  const { startPanelUpgradeRefresh } = await import("@/lib/panelUpgrade");
  const { fetchManualProbe } = await import("@/lib/manualProbe");
  const { readRuleStatusSnapshot, writeRuleStatusSnapshot } = await import("@/lib/ruleStatusCache");

  // 1. startPanelUpgradeRefresh: expired deadline allocates 0 timers; far-future deadline clamps to 32-bit max.
  let intervalCalls = 0, timeoutCalls = 0, lastTimeoutDelay = -1, refreshed = 0;
  const fakeTimers = {
    setInterval: () => { intervalCalls += 1; return 1; },
    clearInterval: () => undefined,
    setTimeout: (_cb: unknown, ms?: number) => { timeoutCalls += 1; lastTimeoutDelay = Number(ms); return 2; },
    clearTimeout: () => undefined,
  } as unknown as Parameters<typeof startPanelUpgradeRefresh>[1]["timers"];
  startPanelUpgradeRefresh(1_000, { now: () => 2_000, timers: fakeTimers, onCountdown: () => undefined, onRefresh: () => { refreshed += 1; } });
  assert.equal(refreshed, 1);
  assert.equal(intervalCalls, 0, "expired deadline must not allocate wasted interval");
  assert.equal(timeoutCalls, 0, "expired deadline must not allocate wasted timeout");

  const h = startPanelUpgradeRefresh(9_000_000_000, { now: () => 1_000, timers: fakeTimers, onCountdown: () => undefined, onRefresh: () => undefined });
  assert.equal(lastTimeoutDelay, 2_147_483_647, "timeout delay must clamp to 32-bit signed max");
  h.dispose();

  // 2. fetchManualProbe: already-aborted signal passes aborted signal immediately without leaking timeout.
  const ac = new AbortController();
  ac.abort(new Error("cancelled-before-fetch"));
  let sawAborted = false;
  await assert.rejects(
    () => fetchManualProbe(async (_input, init) => {
      sawAborted = Boolean(init?.signal?.aborted);
      throw new Error("aborted");
    }, "https://example.invalid/probe", { signal: ac.signal }, Number.NaN),
    /aborted/,
  );
  assert.equal(sawAborted, true);

  // 3. ruleStatusCache: evicts oldest scopes beyond MAX_SCOPES=16.
  for (let u = 1; u <= 20; u += 1) {
    writeRuleStatusSnapshot(`w17-user-${u}`, u, { state: "running", title: "ok", updatedAt: Date.now() });
  }
  assert.equal(readRuleStatusSnapshot("w17-user-20", 20)?.state, "running");
  assert.equal(readRuleStatusSnapshot("w17-user-1", 1), null, "oldest evicted scope must not linger in ruleStatusCache");
});
