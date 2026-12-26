import { useSyncExternalStore } from "react";
import { applyGithubAccelerator, type GithubAcceleratorSettings } from "@shared/githubAccelerator";
import { sanitizeExternalHttpUrl } from "./panelBackendUrlWarning";

export const PANEL_UPGRADE_REFRESH_DELAY_SECONDS = 8, PANEL_UPGRADE_REFRESH_DELAY_MS = 8_000, PANEL_UPGRADE_REFRESH_KEY = "justforward.panel.upgradeRefresh";
export type PanelUpgradeRefresh = { jobKey: string; deadline: number; completed?: boolean };

export function readPanelUpgradeRefresh(storage: Pick<Storage, "getItem">): PanelUpgradeRefresh | null {
  try {
    const v = JSON.parse(storage.getItem(PANEL_UPGRADE_REFRESH_KEY) || "null");
    return v && typeof v.jobKey === "string" && v.jobKey && Number.isFinite(v.deadline) && v.deadline > 0 ? { jobKey: v.jobKey, deadline: v.deadline, completed: v.completed === true } : null;
  } catch { return null; }
}
export function startPanelUpgradeRefresh(deadline: number, opts: { now: () => number; timers: Pick<Window, "setInterval" | "clearInterval" | "setTimeout" | "clearTimeout">; onCountdown: (s: number) => void; onRefresh: () => void }) {
  let stopped = false, interval: number | undefined, timeout: number | undefined;
  const dispose = () => { stopped = true; if (interval !== undefined) { opts.timers.clearInterval(interval); interval = undefined; } if (timeout !== undefined) { opts.timers.clearTimeout(timeout); timeout = undefined; } };
  const check = () => { if (stopped) return; const rem = Math.max(0, Math.ceil((deadline - opts.now()) / 1000)); opts.onCountdown(rem); if (rem === 0) { dispose(); opts.onRefresh(); } };
  check();
  if (!stopped) {
    interval = opts.timers.setInterval(check, 1000);
    const raw = deadline - opts.now();
    timeout = opts.timers.setTimeout(check, Number.isFinite(raw) ? Math.min(2_147_483_647, Math.max(0, raw)) : 0);
  }
  return { check, dispose };
}

let manualPending = false;
const listeners = new Set<() => void>();
export function setManualUpdateCheckPending(p: boolean) { const next = Boolean(p); if (manualPending !== next) { manualPending = next; listeners.forEach((l) => l()); } }
export const useManualUpdateCheckPending = () => useSyncExternalStore((l) => { listeners.add(l); return () => { listeners.delete(l); }; }, () => manualPending, () => manualPending);

export function pickLatestUpdateInfo<T extends { checkedAt?: string | null }>(a: T | null | undefined, b: T | null | undefined): T | null {
  if (!a || !b) return a ?? b ?? null;
  const ta = a.checkedAt ? Date.parse(a.checkedAt) : Number.NaN, tb = b.checkedAt ? Date.parse(b.checkedAt) : Number.NaN;
  return Number.isFinite(ta) && Number.isFinite(tb) ? (tb > ta ? b : a) : Number.isFinite(tb) && !Number.isFinite(ta) ? b : a;
}
const RELEASES_URL = "https://github.com/retvyn/JustForward/releases";
export function getPanelChangelogUrl(version?: string | null, releaseUrl?: string | null, githubAccelerator?: GithubAcceleratorSettings | null) {
  const v = String(version || "").trim(), base = sanitizeExternalHttpUrl(releaseUrl) || (v ? `${RELEASES_URL}/tag/${encodeURIComponent(v.startsWith("v") ? v : `v${v}`)}` : RELEASES_URL);
  return applyGithubAccelerator(base, githubAccelerator);
}
export const isPanelUpgradeStartPending = (r: { success?: boolean | null; pendingReason?: string | null } | null | undefined) => Boolean(r?.pendingReason) || r?.success === false;
export const isTerminalFailedPanelUpgradeStatus = (s: string | null | undefined) => s === "error" || s === "waiting_assets";

export function getPanelUpgradeProgress(job: any, t: (text: string) => string, labels?: { success?: string; runningFallback?: string; idle?: string }) {
  const status = job?.status || "idle", logs = Array.isArray(job?.logs) ? job.logs.join("\n") : "", hit = (ps: RegExp[]) => ps.some((p) => p.test(logs));
  const steps = [
    { label: t("准备升级"), done: status !== "idle" && hit([/开始升级/i, /Starting panel/i, /start/i]) },
    { label: t("检查发布资产"), done: hit([/Release assets/i, /Checking release assets/i, /not available yet/i, /still building/i, /发布资产/i, /构建完成/i, /Docker image/i]) },
    { label: t("下载或拉取资产"), done: hit([/Pulling image/i, /Downloaded newer image/i, /Image is up to date/i, /load metadata/i, /load build context/i, /transferring context/i, /downloaded/i]) },
    { label: t("安装并重启"), done: hit([/Container .* (Creating|Created|Starting|Started|restarting)/i, /Container restarting/i, /docker compose up/i, /已启动/i, /recreate/i, /Restarting container/i]) },
  ];
  if (status === "success") return { percent: 100, label: labels?.success || t("升级完成"), steps: steps.map((s) => ({ ...s, done: true, active: false })) };
  if (status === "waiting_assets") return { percent: 34, label: t("等待 GitHub Actions 构建发布资产"), steps: steps.map((s, i) => ({ ...s, done: i === 0, active: i === 1 })) };
  if (status === "error" || status === "running") {
    const done = steps.filter((s) => s.done).length, idx = Math.min(done, steps.length - 1);
    return { percent: status === "error" ? Math.max(10, done * 22) : Math.min(92, Math.max(12, done * 22 + 8)), label: status === "error" ? t("升级异常") : steps[idx]?.label || labels?.runningFallback || t("正在升级"), steps: steps.map((s, i) => ({ ...s, active: i === idx && !s.done })) };
  }
  return { percent: 0, label: labels?.idle || t("等待升级"), steps: steps.map((s) => ({ ...s, active: false })) };
}
