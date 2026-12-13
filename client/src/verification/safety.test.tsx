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
