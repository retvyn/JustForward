import { performance } from "node:perf_hooks";

const DEFAULT_TIME_SOURCES = ["https://www.cloudflare.com/cdn-cgi/trace", "https://github.com/", "https://www.baidu.com/"];
const DEFAULT_REQUEST_TIMEOUT_MS = 3_500, DEFAULT_REFRESH_INTERVAL_MS = 15 * 60 * 1000, CONSENSUS_TOLERANCE_MS = 5_000;
const MAX_CLOCK_OFFSET_MS = 24 * 60 * 60 * 1000, MAX_SOURCE_AGE_SECONDS = 24 * 60 * 60, FAILURE_LOG_INTERVAL_MS = 6 * 60 * 60 * 1000;

export interface PanelClockSample { source: string; offsetMs: number; roundTripMs: number; remoteTimeMs: number; monotonicMidpointMs: number }
export interface PanelClockConsensus { offsetMs: number; samples: PanelClockSample[]; degraded: boolean }
interface ClockCalibration { trustedAtMs: number; monotonicAtMs: number; monotonicNow: () => number; offsetMs: number; sources: string[]; calibratedAtSystemMs: number }
interface PanelClockLogger { info(message: string): void; warn(message: string): void }
export interface RefreshPanelClockOptions { sources?: string[]; fetchImpl?: typeof fetch; wallNow?: () => number; monotonicNow?: () => number; requestTimeoutMs?: number; allowSingleSource?: boolean; logger?: PanelClockLogger }
export interface InitializePanelClockOptions extends RefreshPanelClockOptions { enabled?: boolean; startRefreshTimer?: boolean; refreshIntervalMs?: number }

let calibration: ClockCalibration | null = null, refreshInFlight: Promise<PanelClockConsensus | null> | null = null, refreshTimer: ReturnType<typeof setInterval> | null = null, initialized = false, lastFailureLogAt = 0;

const envFlagEnabled = (v: string | undefined, fb: boolean) => { const n = String(v || "").trim().toLowerCase(); return n ? !["0", "false", "no", "off"].includes(n) : fb; };
const normalizeTimeSources = (vals: string[]) => { const u = new Set<string>(); for (const v of vals) { try { const url = new URL(v); if (url.protocol === "https:") u.add(url.toString()); } catch {} } return Array.from(u).slice(0, 8); };
const median = (vals: number[]) => { const s = [...vals].sort((a, b) => a - b), m = Math.floor(s.length / 2); return s.length % 2 === 0 ? (s[m - 1] + s[m]) / 2 : s[m]; };
const formatOffset = (ms: number) => `${ms >= 0 ? "+" : ""}${(ms / 1000).toFixed(3)}s`;
const shouldLogFailure = (nowMs: number) => { if (lastFailureLogAt !== 0 && nowMs - lastFailureLogAt < FAILURE_LOG_INTERVAL_MS) return false; lastFailureLogAt = nowMs; return true; };

export function selectPanelClockConsensus(samples: PanelClockSample[], toleranceMs = CONSENSUS_TOLERANCE_MS, allowSingleSource = false): PanelClockConsensus | null {
  const valid = samples.filter((s) => Number.isFinite(s.offsetMs) && Number.isFinite(s.roundTripMs) && s.roundTripMs >= 0 && Math.abs(s.offsetMs) <= MAX_CLOCK_OFFSET_MS).sort((a, b) => a.offsetMs - b.offsetMs);
  if (!valid.length) return null;
  if (valid.length === 1) return allowSingleSource ? { offsetMs: valid[0].offsetMs, samples: valid, degraded: true } : null;
  let best: PanelClockSample[] = [], ambiguous = false;
  for (let start = 0; start < valid.length; start += 1) {
    let end = start;
    while (end + 1 < valid.length && valid[end + 1].offsetMs - valid[start].offsetMs <= toleranceMs) end += 1;
    const cand = valid.slice(start, end + 1);
    if (cand.length > best.length) { best = cand; ambiguous = false; }
    else if (cand.length === best.length && best.length > 0 && Math.abs(median(best.map((s) => s.offsetMs)) - median(cand.map((s) => s.offsetMs))) > toleranceMs) ambiguous = true;
  }
  return best.length < 2 || ambiguous ? null : { offsetMs: median(best.map((s) => s.offsetMs)), samples: best, degraded: false };
}

export async function probePanelClockSource(source: string, opts: Omit<RefreshPanelClockOptions, "sources" | "logger"> = {}): Promise<PanelClockSample | null> {
  const fetchImpl = opts.fetchImpl || globalThis.fetch, wallNow = opts.wallNow || Date.now, monoNow = opts.monotonicNow || performance.now.bind(performance);
  const timeoutMs = Math.max(250, opts.requestTimeoutMs || DEFAULT_REQUEST_TIMEOUT_MS), ctrl = new AbortController(), timer = setTimeout(() => ctrl.abort(), timeoutMs);
  const url = new URL(source); url.searchParams.set("justforward_clock_probe", `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`);
  const startWall = wallNow(), startMono = monoNow();
  let res: Response | null = null;
  try {
    res = await fetchImpl(url.toString(), { method: "GET", redirect: "follow", cache: "no-store", signal: ctrl.signal, headers: { Accept: "text/plain, */*;q=0.1", "Cache-Control": "no-cache", Pragma: "no-cache", "User-Agent": "JustForward-Panel-Clock/1" } });
    if (!res.url || new URL(res.url).protocol !== "https:") return null;
    const endMono = monoNow(), endWall = wallNow(), rtt = Math.max(0, endMono - startMono);
    if (rtt > timeoutMs || Math.abs((endWall - startWall) - rtt) > 1_000) return null;
    const dateMs = Date.parse(String(res.headers.get("date") || ""));
    if (!Number.isFinite(dateMs)) return null;
    const rawAge = Number.parseInt(String(res.headers.get("age") || "0"), 10);
    const remoteTimeMs = dateMs + (Number.isFinite(rawAge) ? Math.min(Math.max(rawAge, 0), MAX_SOURCE_AGE_SECONDS) : 0) * 1000 + 500;
    const offsetMs = remoteTimeMs - (startWall + rtt / 2);
    return Number.isFinite(offsetMs) && Math.abs(offsetMs) <= MAX_CLOCK_OFFSET_MS ? { source, offsetMs, roundTripMs: rtt, remoteTimeMs, monotonicMidpointMs: startMono + rtt / 2 } : null;
  } catch { return null; }
  finally { clearTimeout(timer); if (res?.body) void res.body.cancel().catch(() => undefined); }
}

async function performPanelClockRefresh(opts: RefreshPanelClockOptions) {
  const logger = opts.logger || console, wallNow = opts.wallNow || Date.now, monoNow = opts.monotonicNow || performance.now.bind(performance);
  const raw = String(process.env.JUSTFORWARD_PANEL_TIME_SOURCES || "").trim();
  const sources = normalizeTimeSources(opts.sources ?? (raw ? raw.split(/[\s,;]+/) : DEFAULT_TIME_SOURCES));
  if (!sources.length) { if (shouldLogFailure(wallNow())) logger.warn("[PanelClock] no valid HTTPS time sources configured; using the existing protocol clock"); return null; }
  const samples = (await Promise.all(sources.map((s) => probePanelClockSource(s, { fetchImpl: opts.fetchImpl, wallNow, monotonicNow: monoNow, requestTimeoutMs: opts.requestTimeoutMs })))).filter((s): s is PanelClockSample => s !== null);
  const consensus = selectPanelClockConsensus(samples, CONSENSUS_TOLERANCE_MS, opts.allowSingleSource ?? envFlagEnabled(process.env.JUSTFORWARD_PANEL_TIME_ALLOW_SINGLE_SOURCE, false));
  if (!consensus) { if (shouldLogFailure(wallNow())) logger.warn(`[PanelClock] calibration failed (${samples.length}/${sources.length} usable sources); using the existing protocol clock`); return null; }
  const monotonicAtMs = monoNow(), trustedAtMs = median(consensus.samples.map((s) => s.remoteTimeMs + (monotonicAtMs - s.monotonicMidpointMs))), calibratedAtSystemMs = wallNow(), appliedOffsetMs = trustedAtMs - calibratedAtSystemMs;
  calibration = { trustedAtMs, monotonicAtMs, monotonicNow: monoNow, offsetMs: appliedOffsetMs, sources: consensus.samples.map((s) => s.source), calibratedAtSystemMs };
  lastFailureLogAt = 0;
  logger.info(`[PanelClock] Agent protocol clock calibrated offset=${formatOffset(appliedOffsetMs)} sources=${consensus.samples.length}/${sources.length}${consensus.degraded ? " (single-source fallback)" : ""}`);
  return { ...consensus, offsetMs: appliedOffsetMs };
}

export function refreshPanelClock(opts: RefreshPanelClockOptions = {}) {
  if (!refreshInFlight) refreshInFlight = performPanelClockRefresh(opts).finally(() => { refreshInFlight = null; });
  return refreshInFlight;
}

export async function initializePanelClock(opts: InitializePanelClockOptions = {}) {
  if (initialized) return getPanelClockStatus();
  initialized = true;
  if (!(opts.enabled ?? envFlagEnabled(process.env.JUSTFORWARD_PANEL_TIME_SYNC, true))) { (opts.logger || console).info("[PanelClock] external calibration disabled; Agent protocol uses system time"); return getPanelClockStatus(); }
  await refreshPanelClock(opts);
  if (opts.startRefreshTimer !== false) { refreshTimer = setInterval(() => { void refreshPanelClock(opts); }, Math.max(60_000, opts.refreshIntervalMs || DEFAULT_REFRESH_INTERVAL_MS)); refreshTimer.unref?.(); }
  return getPanelClockStatus();
}

export const panelCryptoNowMs = () => (calibration ? Math.round(calibration.trustedAtMs + (calibration.monotonicNow() - calibration.monotonicAtMs)) : Date.now());
export const getPanelClockStatus = () => (calibration
  ? { calibrated: true as const, offsetMs: calibration.offsetMs, sources: [...calibration.sources], calibratedAtSystemMs: calibration.calibratedAtSystemMs }
  : { calibrated: false as const, offsetMs: 0, sources: [] as string[], calibratedAtSystemMs: null });
export function resetPanelClockForTests() { if (refreshTimer) clearInterval(refreshTimer); refreshTimer = null; refreshInFlight = null; calibration = null; initialized = false; lastFailureLogAt = 0; }
