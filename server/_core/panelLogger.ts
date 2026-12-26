import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { once } from "node:events";
import { performance } from "node:perf_hooks";
import { setBoundedMapValue } from "../boundedCache";
import { getCurrentRequestId } from "../backendListener";

export type FileLogEntry = { id: string | number; level: string; message: string; createdAt: string; [key: string]: unknown };
export type PanelLogLevel = "log" | "info" | "warn" | "error";
export type PanelLogFilterLevel = PanelLogLevel | "all";
export type PanelLogEntry = { id: string | number; level: PanelLogLevel; message: string; requestId?: string; createdAt: string };
const LOG_RETENTION_DAYS = 3, MAX_PENDING_ENTRIES = 10_000, MAX_PENDING_BYTES = 4 * 1024 * 1024, MAX_TRACKED_PATHS = 256;
const pendingAppends = new Map<string, Array<{ line: string; day: string }>>(), pendingBytes = new Map<string, number>(), queuedBytes = new Map<string, number>(), queuedEntries = new Map<string, number>();
const pendingDrops = new Map<string, number>(), pendingDropLoggedAt = new Map<string, number>(), flushScheduled = new Set<string>(), ensuredDirs = new Set<string>(), fileQueues = new Map<string, Promise<void>>();
let nextTempSeq = 1;
const getLogDir = () => process.env.JUSTFORWARD_LOG_DIR?.trim() || (process.platform !== "win32" && fs.existsSync("/data") ? "/data/logs" : path.resolve(process.cwd(), "data", "logs"));
const markDir = (dir: string) => { if (ensuredDirs.has(dir)) return; while (ensuredDirs.size >= MAX_TRACKED_PATHS) { const o = ensuredDirs.values().next().value; if (o === undefined) break; ensuredDirs.delete(o); } ensuredDirs.add(dir); };
const ensureDir = (dir = getLogDir()) => { if (!ensuredDirs.has(dir)) { fs.mkdirSync(dir, { recursive: true }); markDir(dir); } };
export const getLogFileStoreStats = () => ({ ensuredLogDirs: ensuredDirs.size, pendingAppendDrops: pendingDrops.size, pendingAppendDropLoggedAt: pendingDropLoggedAt.size, pendingAppends: pendingAppends.size });
const logDay = (d: Date) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
const retentionStart = (now = new Date()) => { const c = new Date(now); c.setHours(0, 0, 0, 0); c.setDate(c.getDate() - LOG_RETENTION_DAYS + 1); return c; };
const datedPath = (fp: string, day: string) => { const ext = path.extname(fp); return `${fp.slice(0, fp.length - ext.length)}.${day}${ext}`; };
const archivedDay = (fp: string, name: string) => { const ext = path.extname(fp), p = `${path.basename(fp, ext)}.`; if (!name.startsWith(p) || !name.endsWith(ext)) return null; const d = name.slice(p.length, name.length - ext.length); return /^\d{4}-\d{2}-\d{2}$/.test(d) ? d : null; };
const adjCnt = (m: Map<string, number>, k: string, d: number) => { const n = (m.get(k) || 0) + d; if (n > 0) m.set(k, n); else m.delete(k); };
const reportErr = (act: string, fp: string, e: unknown) => { process.stderr.write(`[JustForward] ${act} failed file=${fp}: ${e instanceof Error ? e.message : String(e)}\n`); };
async function rotateFile(fp: string, now = new Date()) {
  const info = await fs.promises.stat(fp).catch((e: NodeJS.ErrnoException) => (e.code === "ENOENT" ? null : Promise.reject(e)));
  if (!info?.isFile() || logDay(info.mtime) >= logDay(now)) return;
  const archive = datedPath(fp, logDay(info.mtime));
  try { await fs.promises.access(archive); } catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e; await fs.promises.rename(fp, archive); return; }
  const reader = fs.createReadStream(fp);
  try { for await (const chunk of reader) await fs.promises.appendFile(archive, chunk); } finally { reader.destroy(); }
  await fs.promises.unlink(fp);
}
async function familyFiles(fp: string, includeExpired = false) {
  const files = await fs.promises.readdir(path.dirname(fp), { withFileTypes: true }).catch((e: NodeJS.ErrnoException) => (e.code === "ENOENT" ? [] : Promise.reject(e))), firstDay = logDay(retentionStart());
  return files.flatMap((f) => !f.isFile() ? [] : f.name === path.basename(fp) ? [{ filePath: fp, day: "9999" }] : (() => { const d = archivedDay(fp, f.name); return d && (includeExpired || d >= firstDay) ? [{ filePath: path.join(path.dirname(fp), f.name), day: d }] : []; })()).sort((a, b) => a.day.localeCompare(b.day));
}
function queueOp<T>(fp: string, op: () => Promise<T>): Promise<T> {
  const res = (fileQueues.get(fp) || Promise.resolve()).catch(() => undefined).then(op), tail = res.then(() => undefined, () => undefined);
  fileQueues.set(fp, tail); void tail.then(() => { if (fileQueues.get(fp) === tail) fileQueues.delete(fp); });
  return res;
}
function queueAppend(fp: string) {
  const chunks = pendingAppends.get(fp); if (!chunks?.length) return fileQueues.get(fp) || Promise.resolve();
  pendingAppends.delete(fp); pendingBytes.delete(fp);
  const bytes = chunks.reduce((s, c) => s + Buffer.byteLength(c.line, "utf8"), 0), entries = chunks.length;
  adjCnt(queuedBytes, fp, bytes); adjCnt(queuedEntries, fp, entries);
  return queueOp(fp, async () => {
    try {
      ensureDir(path.dirname(fp)); await rotateFile(fp);
      const today = logDay(new Date()), groups = new Map<string, string[]>();
      for (const c of chunks) { const t = c.day === today ? fp : datedPath(fp, c.day); (groups.get(t) || (groups.set(t, []), groups.get(t)!)).push(c.line); }
      for (const [target, lines] of groups) {
        const content = lines.join("");
        try { await fs.promises.appendFile(target, content, "utf8"); } catch (err) {
          try { const dir = path.dirname(target); ensuredDirs.delete(dir); await fs.promises.mkdir(dir, { recursive: true }); markDir(dir); await fs.promises.appendFile(target, content, "utf8"); continue; } catch {}
          try { fs.appendFileSync(target, content, "utf8"); } catch (fb) { reportErr("append", target, fb || err); }
        }
      }
    } finally { adjCnt(queuedBytes, fp, -bytes); adjCnt(queuedEntries, fp, -entries); }
  });
}
const parseLine = (line: string): FileLogEntry | null => { try { const e = JSON.parse(line); return e && typeof e === "object" && Number.isFinite(new Date(String(e.createdAt || "")).getTime()) ? (e as FileLogEntry) : null; } catch { return null; } };
const recent = (e: FileLogEntry, cutoff: number) => { const t = new Date(e.createdAt).getTime(); return Number.isFinite(t) && t >= cutoff; };
function recordDrop(fp: string, count = 1) {
  const dropped = (pendingDrops.get(fp) || 0) + Math.max(1, count), nowMono = performance.now();
  setBoundedMapValue(pendingDrops, fp, dropped, MAX_TRACKED_PATHS);
  if (nowMono - (pendingDropLoggedAt.get(fp) ?? -Infinity) < 60_000) return;
  setBoundedMapValue(pendingDropLoggedAt, fp, nowMono, MAX_TRACKED_PATHS);
  process.stderr.write(`[JustForward] log write backlog capped file=${fp}; droppedPending=${dropped}\n`);
}
export function appendJsonLog(fp: string, entry: FileLogEntry) {
  ensureDir(path.dirname(fp));
  const serialized = `${JSON.stringify(entry)}\n`, bytes = Buffer.byteLength(serialized, "utf8");
  if (bytes > MAX_PENDING_BYTES) { recordDrop(fp); return; }
  const chunks = pendingAppends.get(fp) || [], wBytes = queuedBytes.get(fp) || 0, wEntries = queuedEntries.get(fp) || 0;
  let qBytes = pendingBytes.get(fp) || 0, dropped = 0;
  const over = () => chunks.length + wEntries >= MAX_PENDING_ENTRIES || qBytes + wBytes + bytes > MAX_PENDING_BYTES;
  while (over()) { const rm = chunks.shift(); if (!rm) break; qBytes = Math.max(0, qBytes - Buffer.byteLength(rm.line, "utf8")); dropped++; }
  if (dropped) recordDrop(fp, dropped);
  if (over()) { if (chunks.length) pendingBytes.set(fp, qBytes); else { pendingAppends.delete(fp); pendingBytes.delete(fp); } recordDrop(fp); return; }
  const dt = new Date(entry.createdAt);
  chunks.push({ line: serialized, day: logDay(Number.isFinite(dt.getTime()) ? dt : new Date()) });
  pendingAppends.set(fp, chunks); pendingBytes.set(fp, qBytes + bytes);
  if (!flushScheduled.has(fp)) { flushScheduled.add(fp); setImmediate(() => { flushScheduled.delete(fp); void queueAppend(fp).catch((e) => reportErr("flush", fp, e)); }); }
}
async function forEachRecent(fp: string, cutoff: number, visit: (e: FileLogEntry) => void) {
  for (const file of await familyFiles(fp)) {
    const input = fs.createReadStream(file.filePath, { encoding: "utf8" }), rl = readline.createInterface({ input, crlfDelay: Infinity });
    try { for await (const line of rl) { const e = line ? parseLine(line) : null; if (e && recent(e, cutoff)) visit(e); } } finally { rl.close(); input.destroy(); }
  }
}
export function pruneJsonLogFile(fp: string) {
  queueAppend(fp);
  return queueOp(fp, async () => {
    await rotateFile(fp); const cutoff = retentionStart(), firstDay = logDay(cutoff);
    for (const file of await familyFiles(fp, true)) {
      if (file.day < firstDay) { await fs.promises.unlink(file.filePath); continue; }
      const target = file.filePath, tmp = `${target}.${process.pid}.${Date.now()}.${nextTempSeq++}.tmp`;
      const out = fs.createWriteStream(tmp, { encoding: "utf8", flags: "w" }), input = fs.createReadStream(target, { encoding: "utf8" }), rl = readline.createInterface({ input, crlfDelay: Infinity });
      let outErr: unknown = null; out.on("error", (e) => { outErr = e; });
      try {
        for await (const line of rl) { if (outErr) throw outErr; const e = line ? parseLine(line) : null; if (e && recent(e, cutoff.getTime()) && !out.write(`${JSON.stringify(e)}\n`)) await once(out, "drain"); }
        if (outErr) throw outErr; out.end(); await once(out, "finish"); if (outErr) throw outErr;
        await fs.promises.rename(tmp, target);
      } catch (err) { out.destroy(); await fs.promises.rm(tmp, { force: true }).catch(() => undefined); throw err; } finally { rl.close(); input.destroy(); }
    }
  });
}
export async function flushJsonLogWrites(fp?: string) {
  if (fp) { await queueAppend(fp); return; }
  await Promise.all([...new Set([...pendingAppends.keys(), ...fileQueues.keys()])].map(queueAppend));
}
process.once("beforeExit", () => { for (const p of pendingAppends.keys()) void queueAppend(p).catch((e) => reportErr("flush", p, e)); });
const LEVELS: PanelLogLevel[] = ["log", "info", "warn", "error"], NOISY_RE = /^\[AgentEvent\].*(?:event=agent-refresh\b|\b(?:dis)?connected\b)|^\[Agent TCPing\]|^\[(?:TunnelTraffic|Traffic)\]/;
const PANEL_LOG_FILE = path.join(getLogDir(), "panel.jsonl");
let nextLogId = 1, installed = false, retentionStopped = false, retentionTimer: ReturnType<typeof setTimeout> | null = null, retentionRunning = false;
export const computeNextPanelLogRetentionDelayMs = (nowMs = Date.now()) => { const s = Number.isFinite(nowMs) ? nowMs : Date.now(), next = new Date(s); next.setHours(24, 0, 0, 0); return Math.min(86_460_000, Math.max(1_000, next.getTime() - s)); };
export const isPanelLoggerRetentionActive = () => retentionTimer !== null;
export const stopPanelLoggerRetention = () => { retentionStopped = true; if (retentionTimer) { clearTimeout(retentionTimer); retentionTimer = null; } };
const stringifyArg = (a: unknown) => a instanceof Error ? (a.stack || a.message) : typeof a === "string" ? a : (() => { try { return JSON.stringify(a); } catch { return String(a); } })();
export function appendPanelLog(level: PanelLogLevel, ...args: unknown[]) {
  const message = args.map(stringifyArg).join(" ").trim();
  if (!message || (level !== "warn" && level !== "error" && NOISY_RE.test(message))) return;
  const requestId = getCurrentRequestId();
  appendJsonLog(PANEL_LOG_FILE, { id: `${Date.now()}-${nextLogId++}`, level, message, ...(requestId ? { requestId } : {}), createdAt: new Date().toISOString() });
}
const withPanelFile = <T>(op: () => Promise<T>) => { queueAppend(PANEL_LOG_FILE); return queueOp(PANEL_LOG_FILE, op); };
export const getPanelLogs = (): Promise<PanelLogEntry[]> => withPanelFile(async () => { await rotateFile(PANEL_LOG_FILE); const logs: PanelLogEntry[] = []; await forEachRecent(PANEL_LOG_FILE, retentionStart().getTime(), (e) => logs.push(e as PanelLogEntry)); return logs; });
export const clearPanelLogs = () => withPanelFile(async () => { ensureDir(path.dirname(PANEL_LOG_FILE)); for (const f of await familyFiles(PANEL_LOG_FILE, true)) if (f.filePath !== PANEL_LOG_FILE) await fs.promises.unlink(f.filePath); await fs.promises.writeFile(PANEL_LOG_FILE, "", "utf8"); });
export function getPanelLogPage(input: { level?: PanelLogFilterLevel; limit?: number | null; offset?: number | null; all?: boolean } = {}) {
  const level = input.level || "all", all = input.all === true, summary = { all: 0, log: 0, info: 0, warn: 0, error: 0 };
  const limit = all ? 0 : Math.min(Math.max(Math.floor(Number(input.limit) || 200), 1), 500), offset = all ? 0 : Math.max(Math.floor(Number(input.offset) || 0), 0), win = offset + limit;
  const matched: PanelLogEntry[] = []; let total = 0;
  return withPanelFile(async () => {
    await rotateFile(PANEL_LOG_FILE);
    await forEachRecent(PANEL_LOG_FILE, retentionStart().getTime(), (e) => {
      const lv = String(e.level || "").trim().toLowerCase() || "log";
      summary.all++; if (lv === "log" || lv === "info" || lv === "warn" || lv === "error") summary[lv]++;
      if (level !== "all" && lv !== level) return;
      total++; matched.push(e as PanelLogEntry); if (!all && win > 0 && matched.length > win) matched.splice(0, matched.length - win);
    });
    const logs = all ? matched.reverse() : matched.reverse().slice(offset, offset + limit);
    return { logs, total, summary, limit: all ? (logs.length || 1) : limit, offset, hasMore: !all && total > offset + logs.length, nextOffset: offset + logs.length };
  });
}
export async function formatPanelLogsForExport(level: PanelLogFilterLevel = "all", metadata: Record<string, unknown> = {}) {
  const all = await getPanelLogs(), selected = level === "all" ? all : all.filter((e) => e.level === level), summary: Record<string, number> = { all: 0, log: 0, info: 0, warn: 0, error: 0 };
  for (const e of all) { summary[e.level] = (summary[e.level] || 0) + 1; summary.all++; }
  const generatedAt = new Date().toISOString();
  const lines = ["JustForward Panel Logs", `Generated At: ${generatedAt}`, `Level: ${level}`, `Exported Count: ${selected.length}`, `Summary: all=${summary.all}, log=${summary.log}, info=${summary.info}, warn=${summary.warn}, error=${summary.error}`, ...Object.entries(metadata).map(([k, v]) => `${k}: ${String(v ?? "")}`), "", "---- Logs ----", ...selected.map((e) => `[${e.createdAt}] [${e.level.toUpperCase()}]${e.requestId ? ` [req:${e.requestId}]` : ""} ${e.message}`), ""];
  return { content: lines.join("\n"), count: selected.length, generatedAt };
}
export function installPanelLogger() {
  if (installed) return stopPanelLoggerRetention;
  installed = true; retentionStopped = false;
  const runRet = () => { if (retentionStopped || retentionRunning) return; retentionRunning = true; void pruneJsonLogFile(PANEL_LOG_FILE).catch((err) => process.stderr.write(`[JustForward] panel log retention failed: ${err instanceof Error ? err.message : String(err)}\n`)).finally(() => { retentionRunning = false; }); };
  const schedRet = () => { if (retentionStopped) return; if (retentionTimer) clearTimeout(retentionTimer); const t = setTimeout(() => { if (retentionTimer === t) retentionTimer = null; if (!retentionStopped) { runRet(); schedRet(); } }, computeNextPanelLogRetentionDelayMs()); t.unref?.(); retentionTimer = t; };
  runRet(); schedRet();
  for (const level of LEVELS) { const orig = console[level].bind(console); console[level] = (...args: unknown[]) => { appendPanelLog(level, ...args); orig(...args); }; }
  return stopPanelLoggerRetention;
}
