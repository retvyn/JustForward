/** Agent <-> Panel encrypted transport (AES-256-CTR + HMAC-SHA256) + external protocol clock calibration. */
import crypto from "node:crypto";
import { performance } from "node:perf_hooks";
import { consumeAgentAuthChallenge, validateAgentAuthChallenge } from "./agentAuthChallenge";
import { createLazySweep, pruneMapEntries } from "./boundedCache";
import { registerDatabaseCloseHook } from "./dbRuntime";

const TIME_SOURCES = ["https://www.cloudflare.com/cdn-cgi/trace", "https://github.com/", "https://www.baidu.com/"];
let clockCal: { trustedAtMs: number; monoAtMs: number; offsetMs: number; sources: string[]; calibratedAtSystemMs: number } | null = null;
let clockInFlight: Promise<unknown> | null = null, clockInit = false, clockFailLogAt = 0;
const envFlag = (v: string | undefined, fb: boolean) => { const n = String(v || "").trim().toLowerCase(); return n ? !["0", "false", "no", "off"].includes(n) : fb; };
const median = (vals: number[]) => { const s = [...vals].sort((a, b) => a - b), m = Math.floor(s.length / 2); return s.length % 2 === 0 ? (s[m - 1] + s[m]) / 2 : s[m]; };
async function probeTimeSource(source: string) {
  const ctrl = new AbortController(), t = setTimeout(() => ctrl.abort(), 3_500), url = new URL(source);
  url.searchParams.set("justforward_clock_probe", `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`);
  const sw = Date.now(), sm = performance.now(); let res: Response | null = null;
  try {
    res = await fetch(url.toString(), { method: "GET", redirect: "follow", cache: "no-store", signal: ctrl.signal, headers: { Accept: "text/plain, */*;q=0.1", "Cache-Control": "no-cache", Pragma: "no-cache", "User-Agent": "JustForward-Panel-Clock/1" } });
    if (!res.url || new URL(res.url).protocol !== "https:") return null;
    const em = performance.now(), ew = Date.now(), rtt = Math.max(0, em - sm);
    if (rtt > 3_500 || Math.abs((ew - sw) - rtt) > 1_000) return null;
    const dateMs = Date.parse(String(res.headers.get("date") || "")); if (!Number.isFinite(dateMs)) return null;
    const rawAge = Number.parseInt(String(res.headers.get("age") || "0"), 10), remoteTimeMs = dateMs + (Number.isFinite(rawAge) ? Math.min(Math.max(rawAge, 0), 86_400) : 0) * 1000 + 500, offsetMs = remoteTimeMs - (sw + rtt / 2);
    return Number.isFinite(offsetMs) && Math.abs(offsetMs) <= 86_400_000 ? { source, offsetMs, remoteTimeMs, monoMid: sm + rtt / 2 } : null;
  } catch { return null; } finally { clearTimeout(t); if (res?.body) void res.body.cancel().catch(() => undefined); }
}
async function refreshPanelClock() {
  return (clockInFlight ??= (async () => {
    const raw = String(process.env.JUSTFORWARD_PANEL_TIME_SOURCES || "").trim(), srcs = [...new Set((raw ? raw.split(/[\s,;]+/) : TIME_SOURCES).flatMap((v) => { try { const u = new URL(v); return u.protocol === "https:" ? [u.toString()] : []; } catch { return []; } }))].slice(0, 8);
    if (!srcs.length) return;
    const valid = (await Promise.all(srcs.map(probeTimeSource))).filter((s): s is NonNullable<typeof s> => s !== null).sort((a, b) => a.offsetMs - b.offsetMs);
    let best: typeof valid = [], ambig = false;
    if (valid.length === 1 && envFlag(process.env.JUSTFORWARD_PANEL_TIME_ALLOW_SINGLE_SOURCE, false)) best = valid;
    else if (valid.length >= 2) {
      for (let i = 0; i < valid.length; i++) {
        let j = i; while (j + 1 < valid.length && valid[j + 1].offsetMs - valid[i].offsetMs <= 5_000) j++;
        const cand = valid.slice(i, j + 1);
        if (cand.length > best.length) { best = cand; ambig = false; }
        else if (cand.length === best.length && best.length > 0 && Math.abs(median(best.map((s) => s.offsetMs)) - median(cand.map((s) => s.offsetMs))) > 5_000) ambig = true;
      }
      if (best.length < 2 || ambig) best = [];
    }
    if (!best.length) { const now = Date.now(); if (!clockFailLogAt || now - clockFailLogAt >= 6 * 3_600_000) { clockFailLogAt = now; console.warn(`[PanelClock] calibration failed (${valid.length}/${srcs.length} usable sources); using the existing protocol clock`); } return; }
    const monoAtMs = performance.now(), trustedAtMs = median(best.map((s) => s.remoteTimeMs + (monoAtMs - s.monoMid))), calibratedAtSystemMs = Date.now(), offsetMs = trustedAtMs - calibratedAtSystemMs;
    clockCal = { trustedAtMs, monoAtMs, offsetMs, sources: best.map((s) => s.source), calibratedAtSystemMs }; clockFailLogAt = 0;
    console.info(`[PanelClock] Agent protocol clock calibrated offset=${offsetMs >= 0 ? "+" : ""}${(offsetMs / 1000).toFixed(3)}s sources=${best.length}/${srcs.length}`);
  })().finally(() => { clockInFlight = null; }));
}
export async function initializePanelClock() {
  if (clockInit) return; clockInit = true;
  if (!envFlag(process.env.JUSTFORWARD_PANEL_TIME_SYNC, true)) { console.info("[PanelClock] external calibration disabled; Agent protocol uses system time"); return; }
  await refreshPanelClock(); setInterval(() => { void refreshPanelClock(); }, 15 * 60_000).unref?.();
}
export const panelCryptoNowMs = () => (clockCal ? Math.round(clockCal.trustedAtMs + (performance.now() - clockCal.monoAtMs)) : Date.now());
const IV_LEN = 16, REPLAY_WINDOW_MS = 5 * 60_000, REPLAY_CLEANUP_MS = 10_000, REPLAY_TTL_MS = 2 * REPLAY_WINDOW_MS + REPLAY_CLEANUP_MS, REPLAY_MAX = 100_000;
export interface DerivedAgentKeys { enc: Buffer; mac: Buffer; auth: Buffer; encKey: crypto.KeyObject; macKey: crypto.KeyObject; authKey: crypto.KeyObject; fingerprint: string }
export interface EncryptedEnvelope { v: number; iv: string; ct: string; mac: string; ts: number }
const seenEnvelopeMacs = new Map<string, number>(), seenAuthProofs = new Map<string, number>(), replayCleanupAt = new WeakMap<Map<string, number>, number>();
const derivedKeyCache = new Map<string, DerivedAgentKeys>(), candidateFpMaps = new WeakMap<string[], Map<string, string>>();
let replayCleanupSweeps = 0;
const TS_SCRATCH = Buffer.allocUnsafe(8), IV_SCRATCH = Buffer.allocUnsafe(IV_LEN), MAC_A = Buffer.allocUnsafe(32), MAC_B = Buffer.allocUnsafe(32), V1_MAC_PREFIX = Buffer.from("v1");
const HEX_IV_RE = /^[a-f0-9]{32}$/i, HEX_MAC_RE = /^[a-f0-9]{64}$/i, V1_PROOF_RE = /^v1\.([a-f0-9]{32})\.(\d{10,})\.([a-f0-9]{16,64})\.([a-f0-9]{64})$/i;
const V2_PROOF_RE = /^v2\.([a-f0-9]{32})\.([A-Za-z0-9_-]{80,100})\.([a-f0-9]{16,64})\.([a-f0-9]{64})$/;
const replaySweep = createLazySweep(60_000, () => !seenEnvelopeMacs.size && !seenAuthProofs.size, () => {
  const now = performance.now(); pruneMapEntries(seenEnvelopeMacs, (exp) => exp <= now); pruneMapEntries(seenAuthProofs, (exp) => exp <= now); replaySweep.sync();
});
registerDatabaseCloseHook(() => derivedKeyCache.clear());
export function deriveAgentKeysUncached(token: string): DerivedAgentKeys {
  const sha = (salt: string) => crypto.createHash("sha256").update(`${token}|${salt}`);
  const enc = sha("justforward-agent-v1").digest(), mac = sha("justforward-agent-mac").digest(), auth = sha("justforward-agent-auth").digest();
  return { enc, mac, auth, encKey: crypto.createSecretKey(enc), macKey: crypto.createSecretKey(mac), authKey: crypto.createSecretKey(auth), fingerprint: sha("justforward-agent-auth-id").digest("hex").slice(0, 32) };
}
export function getAgentDerivedKeys(token: string): DerivedAgentKeys {
  let keys = derivedKeyCache.get(token); if (keys) return keys;
  if (derivedKeyCache.size >= 4096) derivedKeyCache.clear();
  keys = deriveAgentKeysUncached(token); derivedKeyCache.set(token, keys); return keys;
}
const decodeStrictHex = (v: unknown): Buffer | null => { if (typeof v !== "string" || (v.length & 1) !== 0) return null; const b = Buffer.from(v, "hex"); return b.length === (v.length >>> 1) ? b : null; };
export const agentTokenFingerprint = (token: string) => getAgentDerivedKeys(token).fingerprint;
export function findTokenByFingerprint(tokens: string[], fp: string): string | undefined {
  if (tokens.length <= 4) return tokens.find((t) => agentTokenFingerprint(t) === fp);
  let map = candidateFpMaps.get(tokens);
  if (!map) { map = new Map(); for (const t of tokens) { const f = agentTokenFingerprint(t); if (!map.has(f)) map.set(f, t); } candidateFpMaps.set(tokens, map); }
  return map.get(fp);
}
export function decodeEncryptedEnvelope(body: any): { envelope: EncryptedEnvelope; ctBuffer: Buffer } | null {
  if (!body || typeof body !== "object" || body.v !== 1 || typeof body.iv !== "string" || !HEX_IV_RE.test(body.iv) || typeof body.mac !== "string" || !HEX_MAC_RE.test(body.mac) || typeof body.ts !== "number" || !Number.isSafeInteger(body.ts) || body.ts < 0) return null;
  const ctBuffer = decodeStrictHex(body.ct); return ctBuffer ? { envelope: body as EncryptedEnvelope, ctBuffer } : null;
}
export const isEncryptedEnvelope = (body: any): body is EncryptedEnvelope => decodeEncryptedEnvelope(body) !== null;
function rememberOnce(cache: Map<string, number>, key: string, errMsg: string, now = performance.now()) {
  const exp = cache.get(key) || 0; if (exp > now) throw new Error(errMsg); if (exp > 0) cache.delete(key); const nextClean = replayCleanupAt.get(cache) || 0;
  if (now >= nextClean || nextClean - now > REPLAY_CLEANUP_MS) { replayCleanupAt.set(cache, now + REPLAY_CLEANUP_MS); replayCleanupSweeps++; pruneMapEntries(cache, (t) => t <= now); }
  if (cache.size >= REPLAY_MAX) { pruneMapEntries(cache, (t) => t <= now); while (cache.size >= REPLAY_MAX) { const o = cache.keys().next().value; if (o === undefined) break; cache.delete(o); } }
  cache.set(key, now + REPLAY_TTL_MS); replaySweep.sync();
}
export const getAgentCryptoCacheStats = () => ({ envelopeReplayEntries: seenEnvelopeMacs.size, authReplayEntries: seenAuthProofs.size, derivedKeyEntries: derivedKeyCache.size, replayCleanupSweeps, sweepTimerActive: replaySweep.active() });
export function resetAgentCryptoCaches() { seenEnvelopeMacs.clear(); seenAuthProofs.clear(); derivedKeyCache.clear(); replayCleanupAt.set(seenEnvelopeMacs, 0); replayCleanupAt.set(seenAuthProofs, 0); replayCleanupSweeps = 0; replaySweep.stop(); }
const eqHex32 = (a: string, b: string) => a.length === 64 && b.length === 64 && MAC_A.write(a, 0, 32, "hex") === 32 && MAC_B.write(b, 0, 32, "hex") === 32 && crypto.timingSafeEqual(MAC_A, MAC_B);
const hashBody = (b: string | Buffer) => crypto.createHash("sha256").update(Buffer.isBuffer(b) ? b : (b || ""), Buffer.isBuffer(b) ? undefined : "utf8" as any).digest("hex");
const signProof = (v: "v1" | "v2", token: string, method: string, p: string, body: string | Buffer, factor: string, nonce: string) => crypto.createHmac("sha256", getAgentDerivedKeys(token).authKey).update(`${v}\n${method.toUpperCase()}\n${p}\n${factor}\n${nonce}\n${hashBody(body)}`).digest("hex");
export const signAgentAuthProof = (i: { token: string; method: string; path: string; bodyText?: string | Buffer; ts: number; nonce: string }) => signProof("v1", i.token, i.method, i.path, i.bodyText || "", String(i.ts), i.nonce);
export const signAgentChallengeAuthProof = (i: { token: string; method: string; path: string; bodyText?: string | Buffer; challenge: string; nonce: string }) => signProof("v2", i.token, i.method, i.path, i.bodyText || "", i.challenge, i.nonce);
export function parseAgentAuthProof(raw: string | undefined | null) {
  const v = String(raw || "").trim(), m1 = V1_PROOF_RE.exec(v), m2 = m1 ? null : V2_PROOF_RE.exec(v);
  return m1 ? { version: "v1" as const, fingerprint: m1[1].toLowerCase(), ts: Number(m1[2]), nonce: m1[3].toLowerCase(), sig: m1[4].toLowerCase() } : m2 ? { version: "v2" as const, fingerprint: m2[1].toLowerCase(), challenge: m2[2], nonce: m2[3].toLowerCase(), sig: m2[4].toLowerCase() } : null;
}
export function rememberEncryptedEnvelope(env: EncryptedEnvelope, nowMs?: number) {
  const mac = String(env.mac || "").trim().toLowerCase(); if (!HEX_MAC_RE.test(mac)) throw new Error("Invalid MAC format");
  rememberOnce(seenEnvelopeMacs, mac, "Encrypted request replay detected", nowMs);
}
export function verifyAgentAuthProofDetails(i: { raw: string; candidateTokens: string[]; method: string; path: string; bodyText?: string | Buffer; nowMs?: number }): { token: string; version: "v1" | "v2" } | null {
  const proof = parseAgentAuthProof(i.raw); if (!proof) return null; const nowMs = i.nowMs ?? panelCryptoNowMs();
  if (proof.version === "v1" ? (!Number.isFinite(proof.ts) || Math.abs(nowMs - proof.ts) > REPLAY_WINDOW_MS) : !validateAgentAuthChallenge(proof.challenge)) return null;
  const token = findTokenByFingerprint(i.candidateTokens, proof.fingerprint); if (!token) return null;
  if (!eqHex32(signProof(proof.version, token, i.method, i.path, i.bodyText || "", proof.version === "v1" ? String(proof.ts) : proof.challenge, proof.nonce), proof.sig)) return null;
  if (proof.version === "v2") { if (!consumeAgentAuthChallenge(proof.challenge)) return null; }
  else rememberOnce(seenAuthProofs, `${proof.fingerprint}:${proof.ts}:${proof.nonce}:${proof.sig}`, "Agent auth replay detected");
  return { token, version: proof.version };
}
const computeMac = (macKey: crypto.KeyObject, iv: Buffer, ct: Buffer, ts: number) => {
  TS_SCRATCH.writeUInt32BE(Math.floor(ts / 0x100000000) >>> 0, 0); TS_SCRATCH.writeUInt32BE(ts >>> 0, 4);
  return crypto.createHmac("sha256", macKey).update(V1_MAC_PREFIX).update(iv).update(ct).update(TS_SCRATCH).digest();
};
const finishCipher = (h: Buffer, t: Buffer) => (t.length === 0 ? h : Buffer.concat([h, t]));
export function encryptJsonString(jsonText: string, token: string, opts: { timestampMs?: number } = {}): EncryptedEnvelope {
  const keys = getAgentDerivedKeys(token); crypto.randomFillSync(IV_SCRATCH);
  const cipher = crypto.createCipheriv("aes-256-ctr", keys.encKey, IV_SCRATCH), ct = finishCipher(cipher.update(jsonText, "utf8"), cipher.final()), ts = opts.timestampMs ?? panelCryptoNowMs();
  return { v: 1, iv: IV_SCRATCH.toString("hex"), ct: ct.toString("hex"), mac: computeMac(keys.macKey, IV_SCRATCH, ct, ts).toString("hex"), ts };
}
export const encryptPayload = (payload: any, token: string, opts: { timestampMs?: number } = {}) => encryptJsonString(JSON.stringify(payload), token, opts);
export function decryptPayload(env: EncryptedEnvelope, token: string, opts: { rememberReplay?: boolean; validateTimestamp?: boolean; nowMs?: number; skipEnvelopeValidation?: boolean; ctBuffer?: Buffer } = {}): any {
  if (!opts.skipEnvelopeValidation && (typeof env.iv !== "string" || !HEX_IV_RE.test(env.iv))) throw new Error("Invalid IV format");
  if (!opts.skipEnvelopeValidation && (typeof env.mac !== "string" || !HEX_MAC_RE.test(env.mac))) throw new Error("Invalid MAC format");
  const ct = opts.ctBuffer ?? (opts.skipEnvelopeValidation ? Buffer.from(env.ct, "hex") : decodeStrictHex(env.ct) ?? (() => { throw new Error("Invalid ciphertext format"); })());
  const keys = getAgentDerivedKeys(token);
  if (IV_SCRATCH.write(env.iv, 0, IV_LEN, "hex") !== IV_LEN) throw new Error("Invalid IV length");
  if (opts.validateTimestamp !== false && Math.abs((opts.nowMs ?? panelCryptoNowMs()) - env.ts) > REPLAY_WINDOW_MS) throw new Error("Request timestamp out of window (replay protection)");
  if (typeof env.mac !== "string" || MAC_A.write(env.mac, 0, 32, "hex") !== 32) throw new Error("Invalid MAC format");
  const macExp = computeMac(keys.macKey, IV_SCRATCH, ct, env.ts);
  if (macExp.length !== 32 || !crypto.timingSafeEqual(macExp, MAC_A)) throw new Error("MAC verification failed");
  if (opts.rememberReplay !== false) rememberOnce(seenEnvelopeMacs, env.mac.toLowerCase(), "Encrypted request replay detected");
  const decipher = crypto.createDecipheriv("aes-256-ctr", keys.encKey, IV_SCRATCH);
  return JSON.parse(finishCipher(decipher.update(ct), decipher.final()).toString("utf8"));
}
export function decryptPayloadWithCandidates(env: EncryptedEnvelope, tokens: string[], opts: { validateTimestamp?: boolean; nowMs?: number; skipEnvelopeValidation?: boolean; ctBuffer?: Buffer } = {}) {
  let lastErr: Error | null = null;
  for (const tok of tokens) try { return { token: tok, payload: decryptPayload(env, tok, { ...opts, rememberReplay: false }) }; } catch (e: any) { lastErr = e instanceof Error ? e : new Error(String(e)); }
  throw lastErr || new Error("No token candidates available");
}
