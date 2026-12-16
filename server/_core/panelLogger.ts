import { appendJsonLog, clearJsonLogFile, getLogFilePath, pruneJsonLogFile, readRecentJsonLogPageAsync, readRecentJsonLogsAsync } from "../logFileStore";
import { getCurrentRequestId } from "../requestContext";

export type PanelLogLevel = "log" | "info" | "warn" | "error";
export type PanelLogFilterLevel = PanelLogLevel | "all";
export type PanelLogEntry = { id: string | number; level: PanelLogLevel; message: string; requestId?: string; createdAt: string };

const LEVELS: PanelLogLevel[] = ["log", "info", "warn", "error"];
const NOISY_RE = /^\[AgentEvent\].*(?:event=agent-refresh\b|\b(?:dis)?connected\b)|^\[Agent TCPing\]|^\[(?:TunnelTraffic|Traffic)\]/;
const PANEL_LOG_FILE = getLogFilePath("panel.jsonl");
const MAX_RETENTION_DELAY_MS = 86_460_000;
let nextLogId = 1;
let installed = false;
let retentionStopped = false;
let retentionTimer: ReturnType<typeof setTimeout> | null = null;
let retentionRunning = false;

export function computeNextPanelLogRetentionDelayMs(nowMs = Date.now()) {
  const safeNow = Number.isFinite(nowMs) ? nowMs : Date.now();
  const next = new Date(safeNow);
  next.setHours(24, 0, 0, 0);
  return Math.min(MAX_RETENTION_DELAY_MS, Math.max(1_000, next.getTime() - safeNow));
}
export const isPanelLoggerRetentionActive = () => retentionTimer !== null;
export function stopPanelLoggerRetention() {
  retentionStopped = true;
  if (retentionTimer) { clearTimeout(retentionTimer); retentionTimer = null; }
}

const stringifyArg = (arg: unknown) => {
  if (arg instanceof Error) return arg.stack || arg.message;
  if (typeof arg === "string") return arg;
  try { return JSON.stringify(arg); } catch { return String(arg); }
};

export function appendPanelLog(level: PanelLogLevel, ...args: unknown[]) {
  const message = args.map(stringifyArg).join(" ").trim();
  if (!message || (level !== "warn" && level !== "error" && NOISY_RE.test(message))) return;
  const requestId = getCurrentRequestId();
  appendJsonLog(PANEL_LOG_FILE, {
    id: `${Date.now()}-${nextLogId++}`,
    level,
    message,
    ...(requestId ? { requestId } : {}),
    createdAt: new Date().toISOString(),
  });
}

export const getPanelLogs = async () => await readRecentJsonLogsAsync(PANEL_LOG_FILE) as PanelLogEntry[];
export const clearPanelLogs = async () => { await clearJsonLogFile(PANEL_LOG_FILE); };

export async function getPanelLogPage(input: { level?: PanelLogFilterLevel; limit?: number | null; offset?: number | null; all?: boolean } = {}) {
  const level = input.level || "all";
  if (input.all === true) {
    const allLogs = await getPanelLogs();
    const summary = { all: 0, log: 0, info: 0, warn: 0, error: 0 };
    const matched: PanelLogEntry[] = [];
    for (const entry of allLogs) {
      const lv = String(entry.level || "").trim().toLowerCase() || "log";
      summary.all += 1;
      if (lv === "log" || lv === "info" || lv === "warn" || lv === "error") summary[lv] += 1;
      if (level === "all" || lv === level) matched.push(entry);
    }
    const logs = matched.reverse();
    return { logs, total: logs.length, summary, limit: logs.length || 1, offset: 0, hasMore: false, nextOffset: logs.length };
  }
  const page = await readRecentJsonLogPageAsync<PanelLogEntry>(PANEL_LOG_FILE, { level, limit: input.limit, offset: input.offset });
  return {
    ...page,
    summary: { all: page.summary.all || 0, log: page.summary.log || 0, info: page.summary.info || 0, warn: page.summary.warn || 0, error: page.summary.error || 0 },
  };
}

export async function formatPanelLogsForExport(level: PanelLogFilterLevel = "all", metadata: Record<string, unknown> = {}) {
  const currentLogs = await getPanelLogs();
  const selectedLogs = level === "all" ? currentLogs : currentLogs.filter((e) => e.level === level);
  const summary: Record<string, number> = { all: 0, log: 0, info: 0, warn: 0, error: 0 };
  for (const e of currentLogs) { summary[e.level] = (summary[e.level] || 0) + 1; summary.all += 1; }
  const generatedAt = new Date().toISOString();
  const lines = [
    "JustForward Panel Logs", `Generated At: ${generatedAt}`, `Level: ${level}`, `Exported Count: ${selectedLogs.length}`,
    `Summary: all=${summary.all}, log=${summary.log}, info=${summary.info}, warn=${summary.warn}, error=${summary.error}`,
    ...Object.entries(metadata).map(([k, v]) => `${k}: ${String(v ?? "")}`),
    "", "---- Logs ----",
    ...selectedLogs.map((e) => `[${e.createdAt}] [${e.level.toUpperCase()}]${e.requestId ? ` [req:${e.requestId}]` : ""} ${e.message}`),
    "",
  ];
  return { content: lines.join("\n"), count: selectedLogs.length, generatedAt };
}

export function installPanelLogger() {
  if (installed) return stopPanelLoggerRetention;
  installed = true;
  retentionStopped = false;
  const runRetention = () => {
    if (retentionStopped || retentionRunning) return;
    retentionRunning = true;
    void pruneJsonLogFile(PANEL_LOG_FILE).catch((err) => {
      process.stderr.write(`[JustForward] panel log retention failed: ${err instanceof Error ? err.message : String(err)}\n`);
    }).finally(() => { retentionRunning = false; });
  };
  const scheduleRetention = () => {
    if (retentionStopped) return;
    if (retentionTimer) { clearTimeout(retentionTimer); retentionTimer = null; }
    const timer = setTimeout(() => {
      if (retentionTimer === timer) retentionTimer = null;
      if (retentionStopped) return;
      runRetention();
      scheduleRetention();
    }, computeNextPanelLogRetentionDelayMs());
    timer.unref?.();
    retentionTimer = timer;
  };
  runRetention();
  scheduleRetention();
  for (const level of LEVELS) {
    const orig = console[level].bind(console);
    console[level] = (...args: unknown[]) => { appendPanelLog(level, ...args); orig(...args); };
  }
  return stopPanelLoggerRetention;
}
