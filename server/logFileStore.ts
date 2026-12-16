import fs from "fs";
import path from "path";
import readline from "readline";
import { once } from "events";
import { performance } from "node:perf_hooks";
import { setBoundedMapValue } from "./boundedCache";

export type FileLogEntry = { id: string | number; level: string; message: string; createdAt: string; [key: string]: unknown };
export type JsonLogPageOptions = { level?: string | null; hostId?: number | null; limit?: number | null; offset?: number | null };
export type JsonLogPageResult<T extends FileLogEntry = FileLogEntry> = { logs: T[]; total: number; summary: Record<string, number>; limit: number; offset: number; hasMore: boolean; nextOffset: number };

export const LOG_RETENTION_DAYS = 3;
const DEFAULT_PAGE_LIMIT = 200, MAX_PAGE_LIMIT = 500, MAX_PENDING_APPEND_ENTRIES = 10_000, MAX_PENDING_APPEND_BYTES = 4 * 1024 * 1024, MAX_TRACKED_LOG_PATHS = 256;
const pendingAppends = new Map<string, Array<{ line: string; day: string }>>();
const pendingAppendBytes = new Map<string, number>(), queuedAppendBytes = new Map<string, number>(), queuedAppendEntries = new Map<string, number>();
const pendingAppendDrops = new Map<string, number>(), pendingAppendDropLoggedAt = new Map<string, number>();
const appendFlushScheduled = new Set<string>(), ensuredLogDirs = new Set<string>();
const fileOperationQueues = new Map<string, Promise<void>>();
let nextTempSeq = 1;

export const getLogDir = () => process.env.JUSTFORWARD_LOG_DIR?.trim() || (process.platform !== "win32" && fs.existsSync("/data") ? "/data/logs" : path.resolve(process.cwd(), "data", "logs"));
export const getLogFilePath = (filename: string) => path.join(getLogDir(), filename);
const markEnsuredLogDir = (dir: string) => {
  if (ensuredLogDirs.has(dir)) return;
  while (ensuredLogDirs.size >= MAX_TRACKED_LOG_PATHS) {
    const oldest = ensuredLogDirs.values().next().value;
    if (oldest === undefined) break;
    ensuredLogDirs.delete(oldest);
  }
  ensuredLogDirs.add(dir);
};
const ensureLogDir = (dir = getLogDir()) => { if (!ensuredLogDirs.has(dir)) { fs.mkdirSync(dir, { recursive: true }); markEnsuredLogDir(dir); } };
export const getLogFileStoreStats = () => ({ ensuredLogDirs: ensuredLogDirs.size, pendingAppendDrops: pendingAppendDrops.size, pendingAppendDropLoggedAt: pendingAppendDropLoggedAt.size, pendingAppends: pendingAppends.size });
const logDay = (d: Date) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
const retentionStart = (now = new Date()) => { const c = new Date(now); c.setHours(0, 0, 0, 0); c.setDate(c.getDate() - LOG_RETENTION_DAYS + 1); return c; };
export const datedJsonLogPath = (filePath: string, day: string) => { const ext = path.extname(filePath); return `${filePath.slice(0, filePath.length - ext.length)}.${day}${ext}`; };
const archivedLogDay = (filePath: string, filename: string) => { const ext = path.extname(filePath), p = `${path.basename(filePath, ext)}.`; if (!filename.startsWith(p) || !filename.endsWith(ext)) return null; const d = filename.slice(p.length, filename.length - ext.length); return /^\d{4}-\d{2}-\d{2}$/.test(d) ? d : null; };
const adjustCounter = (m: Map<string, number>, k: string, d: number) => { const n = (m.get(k) || 0) + d; if (n > 0) m.set(k, n); else m.delete(k); };
const reportLogFileError = (action: string, filePath: string, e: unknown) => { process.stderr.write(`[JustForward] ${action} failed file=${filePath}: ${e instanceof Error ? e.message : String(e)}\n`); };

async function rotateJsonLogFile(filePath: string, now = new Date()) {
  const info = await fs.promises.stat(filePath).catch((e: NodeJS.ErrnoException) => (e.code === "ENOENT" ? null : Promise.reject(e)));
  if (!info?.isFile() || logDay(info.mtime) >= logDay(now)) return;
  const archive = datedJsonLogPath(filePath, logDay(info.mtime));
  try { await fs.promises.access(archive); }
  catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e; await fs.promises.rename(filePath, archive); return; }
  const reader = fs.createReadStream(filePath);
  try { for await (const chunk of reader) await fs.promises.appendFile(archive, chunk); }
  finally { reader.destroy(); }
  await fs.promises.unlink(filePath);
}

async function logFamilyFiles(filePath: string, includeExpired = false) {
  const files = await fs.promises.readdir(path.dirname(filePath), { withFileTypes: true }).catch((e: NodeJS.ErrnoException) => (e.code === "ENOENT" ? [] : Promise.reject(e)));
  const firstDay = logDay(retentionStart());
  return files.flatMap((f) => {
    if (!f.isFile()) return [];
    if (f.name === path.basename(filePath)) return [{ filePath, day: "9999" }];
    const day = archivedLogDay(filePath, f.name);
    return day && (includeExpired || day >= firstDay) ? [{ filePath: path.join(path.dirname(filePath), f.name), day }] : [];
  }).sort((a, b) => a.day.localeCompare(b.day));
}

function queueFileOperation<T>(filePath: string, op: () => Promise<T>): Promise<T> {
  const result = (fileOperationQueues.get(filePath) || Promise.resolve()).catch(() => undefined).then(op);
  const tail = result.then(() => undefined, () => undefined);
  fileOperationQueues.set(filePath, tail);
  void tail.then(() => { if (fileOperationQueues.get(filePath) === tail) fileOperationQueues.delete(filePath); });
  return result;
}

function queuePendingAppend(filePath: string) {
  const chunks = pendingAppends.get(filePath);
  if (!chunks?.length) return fileOperationQueues.get(filePath) || Promise.resolve();
  pendingAppends.delete(filePath); pendingAppendBytes.delete(filePath);
  const bytes = chunks.reduce((s, c) => s + Buffer.byteLength(c.line, "utf8"), 0), entries = chunks.length;
  adjustCounter(queuedAppendBytes, filePath, bytes); adjustCounter(queuedAppendEntries, filePath, entries);
  return queueFileOperation(filePath, async () => {
    try {
      ensureLogDir(path.dirname(filePath)); await rotateJsonLogFile(filePath);
      const today = logDay(new Date()), groups = new Map<string, string[]>();
      for (const c of chunks) { const t = c.day === today ? filePath : datedJsonLogPath(filePath, c.day); const a = groups.get(t) || []; a.push(c.line); groups.set(t, a); }
      for (const [target, lines] of groups) {
        const content = lines.join("");
        try { await fs.promises.appendFile(target, content, "utf8"); }
        catch (err) {
          try { const dir = path.dirname(target); ensuredLogDirs.delete(dir); await fs.promises.mkdir(dir, { recursive: true }); markEnsuredLogDir(dir); await fs.promises.appendFile(target, content, "utf8"); continue; } catch {}
          try { fs.appendFileSync(target, content, "utf8"); } catch (fb) { reportLogFileError("append", target, fb || err); }
        }
      }
    } finally { adjustCounter(queuedAppendBytes, filePath, -bytes); adjustCounter(queuedAppendEntries, filePath, -entries); }
  });
}

function parseLogLine(line: string): FileLogEntry | null {
  try { const e = JSON.parse(line); return e && typeof e === "object" && Number.isFinite(new Date(String(e.createdAt || "")).getTime()) ? (e as FileLogEntry) : null; }
  catch { return null; }
}
const recentEntry = (e: FileLogEntry, cutoff: number) => { const t = new Date(e.createdAt).getTime(); return Number.isFinite(t) && t >= cutoff; };
const normalizeLevel = (l: unknown) => String(l || "").trim().toLowerCase();

function recordPendingAppendDrop(filePath: string, count = 1) {
  const dropped = (pendingAppendDrops.get(filePath) || 0) + Math.max(1, count), nowMono = performance.now();
  setBoundedMapValue(pendingAppendDrops, filePath, dropped, MAX_TRACKED_LOG_PATHS);
  const lastLogged = pendingAppendDropLoggedAt.get(filePath) ?? Number.NEGATIVE_INFINITY;
  if (nowMono - lastLogged < 60_000) return;
  setBoundedMapValue(pendingAppendDropLoggedAt, filePath, nowMono, MAX_TRACKED_LOG_PATHS);
  process.stderr.write(`[JustForward] log write backlog capped file=${filePath}; droppedPending=${dropped}\n`);
}

export function appendJsonLog(filePath: string, entry: FileLogEntry) {
  ensureLogDir(path.dirname(filePath));
  const serialized = `${JSON.stringify(entry)}\n`, serializedBytes = Buffer.byteLength(serialized, "utf8");
  if (serializedBytes > MAX_PENDING_APPEND_BYTES) { recordPendingAppendDrop(filePath); return; }
  const chunks = pendingAppends.get(filePath) || [], writingBytes = queuedAppendBytes.get(filePath) || 0, writingEntries = queuedAppendEntries.get(filePath) || 0;
  let queuedBytes = pendingAppendBytes.get(filePath) || 0, dropped = 0;
  const overBudget = () => chunks.length + writingEntries >= MAX_PENDING_APPEND_ENTRIES || queuedBytes + writingBytes + serializedBytes > MAX_PENDING_APPEND_BYTES;
  while (overBudget()) { const rm = chunks.shift(); if (rm === undefined) break; queuedBytes = Math.max(0, queuedBytes - Buffer.byteLength(rm.line, "utf8")); dropped += 1; }
  if (dropped > 0) recordPendingAppendDrop(filePath, dropped);
  if (overBudget()) {
    if (chunks.length > 0) pendingAppendBytes.set(filePath, queuedBytes); else { pendingAppends.delete(filePath); pendingAppendBytes.delete(filePath); }
    recordPendingAppendDrop(filePath); return;
  }
  const createdAt = new Date(entry.createdAt);
  chunks.push({ line: serialized, day: logDay(Number.isFinite(createdAt.getTime()) ? createdAt : new Date()) });
  pendingAppends.set(filePath, chunks); pendingAppendBytes.set(filePath, queuedBytes + serializedBytes);
  if (appendFlushScheduled.has(filePath)) return;
  appendFlushScheduled.add(filePath);
  setImmediate(() => { appendFlushScheduled.delete(filePath); void queuePendingAppend(filePath).catch((e) => reportLogFileError("flush", filePath, e)); });
}

async function forEachRecentLogEntry(filePath: string, cutoff: number, visit: (e: FileLogEntry) => void) {
  for (const file of await logFamilyFiles(filePath)) {
    const input = fs.createReadStream(file.filePath, { encoding: "utf8" });
    const rl = readline.createInterface({ input, crlfDelay: Infinity });
    try {
      for await (const line of rl) {
        const e = line ? parseLogLine(line) : null;
        if (e && recentEntry(e, cutoff)) visit(e);
      }
    } finally {
      rl.close();
      input.destroy();
    }
  }
}

export async function readRecentJsonLogPageAsync<T extends FileLogEntry = FileLogEntry>(filePath: string, options: JsonLogPageOptions = {}): Promise<JsonLogPageResult<T>> {
  const limit = Math.min(Math.max(Math.floor(Number(options.limit) || DEFAULT_PAGE_LIMIT), 1), MAX_PAGE_LIMIT);
  const offset = Math.max(Math.floor(Number(options.offset) || 0), 0);
  const filterLevel = normalizeLevel(options.level || "all"), hostId = Number(options.hostId || 0), filterHost = Number.isFinite(hostId) && hostId > 0;
  const summary: Record<string, number> = { all: 0 }, windowSize = offset + limit, windowLogs: T[] = [];
  let total = 0;
  queuePendingAppend(filePath);
  return queueFileOperation(filePath, async () => {
    await rotateJsonLogFile(filePath);
    await forEachRecentLogEntry(filePath, retentionStart().getTime(), (entry) => {
      if (filterHost && Number(entry.hostId || 0) !== hostId) return;
      const lvl = normalizeLevel(entry.level) || "log";
      summary.all = (summary.all || 0) + 1; summary[lvl] = (summary[lvl] || 0) + 1;
      if (filterLevel !== "all" && lvl !== filterLevel) return;
      total += 1;
      if (windowSize > 0) { windowLogs.push(entry as T); if (windowLogs.length > windowSize) windowLogs.splice(0, windowLogs.length - windowSize); }
    });
    const logs = windowLogs.reverse().slice(offset, offset + limit);
    return { logs, total, summary, limit, offset, hasMore: total > offset + logs.length, nextOffset: offset + logs.length };
  });
}

export async function readRecentJsonLogsAsync(filePath: string) {
  queuePendingAppend(filePath);
  return queueFileOperation(filePath, async () => {
    await rotateJsonLogFile(filePath);
    const logs: FileLogEntry[] = [];
    await forEachRecentLogEntry(filePath, retentionStart().getTime(), (e) => logs.push(e));
    return logs;
  });
}

export function pruneJsonLogFile(filePath: string) {
  queuePendingAppend(filePath);
  return queueFileOperation(filePath, async () => {
    await rotateJsonLogFile(filePath);
    const cutoff = retentionStart(), firstDay = logDay(cutoff);
    for (const file of await logFamilyFiles(filePath, true)) {
      if (file.day < firstDay) { await fs.promises.unlink(file.filePath); continue; }
      const target = file.filePath, tempPath = `${target}.${process.pid}.${Date.now()}.${nextTempSeq++}.tmp`;
      const output = fs.createWriteStream(tempPath, { encoding: "utf8", flags: "w" });
      let outputErr: unknown = null;
      output.on("error", (e) => { outputErr = e; });
      const input = fs.createReadStream(target, { encoding: "utf8" });
      const rl = readline.createInterface({ input, crlfDelay: Infinity });
      try {
        for await (const line of rl) {
          if (outputErr) throw outputErr;
          const e = line ? parseLogLine(line) : null;
          if (e && recentEntry(e, cutoff.getTime()) && !output.write(`${JSON.stringify(e)}\n`)) await once(output, "drain");
        }
        if (outputErr) throw outputErr;
        output.end(); await once(output, "finish");
        if (outputErr) throw outputErr;
        await fs.promises.rename(tempPath, target);
      } catch (err) {
        output.destroy();
        await fs.promises.rm(tempPath, { force: true }).catch(() => undefined);
        throw err;
      } finally {
        rl.close();
        input.destroy();
      }
    }
  });
}

export function clearJsonLogFile(filePath: string) {
  queuePendingAppend(filePath);
  return queueFileOperation(filePath, async () => {
    ensureLogDir(path.dirname(filePath));
    for (const f of await logFamilyFiles(filePath, true)) if (f.filePath !== filePath) await fs.promises.unlink(f.filePath);
    await fs.promises.writeFile(filePath, "", "utf8");
  });
}

export async function flushJsonLogWrites(filePath?: string) {
  if (filePath) { await queuePendingAppend(filePath); return; }
  await Promise.all(Array.from(new Set([...pendingAppends.keys(), ...fileOperationQueues.keys()]), (t) => queuePendingAppend(t)));
}

process.once("beforeExit", () => { for (const p of pendingAppends.keys()) void queuePendingAppend(p).catch((e) => reportLogFileError("flush", p, e)); });
