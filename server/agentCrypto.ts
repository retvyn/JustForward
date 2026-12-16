/** Agent <-> 面板 通讯加密模块（AES-256-CTR + HMAC-SHA256，Encrypt-then-MAC） */
import crypto from "crypto";
import { performance } from "node:perf_hooks";
import { panelCryptoNowMs } from "./panelClock";
import { consumeAgentAuthChallenge, validateAgentAuthChallenge } from "./agentAuthChallenge";
import { registerDatabaseCloseHook } from "./dbRuntime";

const IV_LEN = 16;
const REPLAY_WINDOW_MS = 5 * 60 * 1000;
const REPLAY_CLEANUP_INTERVAL_MS = 10_000;
const REPLAY_TTL_MS = 2 * REPLAY_WINDOW_MS + REPLAY_CLEANUP_INTERVAL_MS;
const REPLAY_MAX_ENTRIES = 100_000;
const DERIVED_KEY_CACHE_LIMIT = 4096;

export interface DerivedAgentKeys {
  enc: Buffer; mac: Buffer; auth: Buffer;
  encKey: crypto.KeyObject; macKey: crypto.KeyObject; authKey: crypto.KeyObject;
  fingerprint: string;
}

const seenEnvelopeMacs = new Map<string, number>();
const seenAuthProofs = new Map<string, number>();
const replayCleanupAt = new WeakMap<Map<string, number>, number>();
const derivedKeyCache = new Map<string, DerivedAgentKeys>();
const candidateFpMaps = new WeakMap<string[], Map<string, string>>();
let replayCleanupSweeps = 0;

// Reusable scratch buffers (JS single-threaded) to avoid per-frame allocations on hot verification paths.
const TS_SCRATCH = Buffer.allocUnsafe(8);
const IV_SCRATCH = Buffer.allocUnsafe(IV_LEN);
const MAC_SCRATCH_A = Buffer.allocUnsafe(32);
const MAC_SCRATCH_B = Buffer.allocUnsafe(32);
const V1_MAC_PREFIX = Buffer.from("v1");
const HEX_IV_RE = /^[a-f0-9]{32}$/i;
const HEX_MAC_RE = /^[a-f0-9]{64}$/i;
const V1_PROOF_RE = /^v1\.([a-f0-9]{32})\.(\d{10,})\.([a-f0-9]{16,64})\.([a-f0-9]{64})$/i;
const V2_PROOF_RE = /^v2\.([a-f0-9]{32})\.([A-Za-z0-9_-]{80,100})\.([a-f0-9]{16,64})\.([a-f0-9]{64})$/;

export interface EncryptedEnvelope { v: number; iv: string; ct: string; mac: string; ts: number; }

export function deriveAgentKeysUncached(token: string): DerivedAgentKeys {
  const sha = (salt: string) => crypto.createHash("sha256").update(`${token}|${salt}`);
  const enc = sha("justforward-agent-v1").digest();
  const mac = sha("justforward-agent-mac").digest();
  const auth = sha("justforward-agent-auth").digest();
  return {
    enc, mac, auth,
    encKey: crypto.createSecretKey(enc),
    macKey: crypto.createSecretKey(mac),
    authKey: crypto.createSecretKey(auth),
    fingerprint: sha("justforward-agent-auth-id").digest("hex").slice(0, 32),
  };
}

export function getAgentDerivedKeys(token: string): DerivedAgentKeys {
  let keys = derivedKeyCache.get(token);
  if (keys) return keys;
  if (derivedKeyCache.size >= DERIVED_KEY_CACHE_LIMIT) derivedKeyCache.clear();
  keys = deriveAgentKeysUncached(token);
  derivedKeyCache.set(token, keys);
  return keys;
}

function decodeStrictHexBuffer(v: unknown): Buffer | null {
  if (typeof v !== "string" || (v.length & 1) !== 0) return null;
  const buf = Buffer.from(v, "hex");
  return buf.length === (v.length >>> 1) ? buf : null;
}
export const agentTokenFingerprint = (token: string): string => getAgentDerivedKeys(token).fingerprint;

export function findTokenByFingerprint(candidateTokens: string[], fingerprint: string): string | undefined {
  if (candidateTokens.length <= 4) return candidateTokens.find((t) => agentTokenFingerprint(t) === fingerprint);
  let map = candidateFpMaps.get(candidateTokens);
  if (!map) {
    map = new Map<string, string>();
    for (let i = 0; i < candidateTokens.length; i += 1) {
      const t = candidateTokens[i], fp = agentTokenFingerprint(t);
      if (!map.has(fp)) map.set(fp, t);
    }
    candidateFpMaps.set(candidateTokens, map);
  }
  return map.get(fingerprint);
}

export function decodeEncryptedEnvelope(body: any): { envelope: EncryptedEnvelope; ctBuffer: Buffer } | null {
  if (
    !body || typeof body !== "object" || body.v !== 1
    || typeof body.iv !== "string" || !HEX_IV_RE.test(body.iv)
    || typeof body.mac !== "string" || !HEX_MAC_RE.test(body.mac)
    || typeof body.ts !== "number" || !Number.isSafeInteger(body.ts) || body.ts < 0
  ) return null;
  const ctBuffer = decodeStrictHexBuffer(body.ct);
  return ctBuffer ? { envelope: body as EncryptedEnvelope, ctBuffer } : null;
}

export function isEncryptedEnvelope(body: any): body is EncryptedEnvelope {
  return decodeEncryptedEnvelope(body) !== null;
}

const sweepExpired = (cache: Map<string, number>, now: number) => { for (const [k, exp] of cache) if (exp <= now) cache.delete(k); };
let replaySweepTimer: ReturnType<typeof setInterval> | null = null;
function stopReplaySweepTimer() {
  if (replaySweepTimer) { clearInterval(replaySweepTimer); replaySweepTimer = null; }
}
function ensureReplaySweepTimer() {
  if (replaySweepTimer) return;
  replaySweepTimer = setInterval(() => {
    const now = performance.now();
    if (seenEnvelopeMacs.size > 0) sweepExpired(seenEnvelopeMacs, now);
    if (seenAuthProofs.size > 0) sweepExpired(seenAuthProofs, now);
    if (seenEnvelopeMacs.size === 0 && seenAuthProofs.size === 0) stopReplaySweepTimer();
  }, 60_000);
  replaySweepTimer.unref?.();
}
registerDatabaseCloseHook(() => { derivedKeyCache.clear(); });

function rememberOnce(cache: Map<string, number>, key: string, errorMessage: string, now = performance.now()) {
  const exp = cache.get(key) || 0;
  if (exp > now) throw new Error(errorMessage);
  if (exp > 0) cache.delete(key);
  const nextCleanup = replayCleanupAt.get(cache) || 0;
  if (now >= nextCleanup || nextCleanup - now > REPLAY_CLEANUP_INTERVAL_MS) {
    replayCleanupAt.set(cache, now + REPLAY_CLEANUP_INTERVAL_MS);
    replayCleanupSweeps += 1;
    sweepExpired(cache, now);
  }
  if (cache.size >= REPLAY_MAX_ENTRIES) {
    sweepExpired(cache, now);
    while (cache.size >= REPLAY_MAX_ENTRIES) {
      const oldest = cache.keys().next().value;
      if (oldest === undefined) break;
      cache.delete(oldest);
    }
  }
  cache.set(key, now + REPLAY_TTL_MS);
  ensureReplaySweepTimer();
}

export const getAgentCryptoCacheStats = () => ({
  envelopeReplayEntries: seenEnvelopeMacs.size,
  authReplayEntries: seenAuthProofs.size,
  derivedKeyEntries: derivedKeyCache.size,
  replayCleanupSweeps,
  sweepTimerActive: replaySweepTimer !== null,
});

export function resetAgentCryptoCaches() {
  seenEnvelopeMacs.clear(); seenAuthProofs.clear(); derivedKeyCache.clear();
  replayCleanupAt.set(seenEnvelopeMacs, 0); replayCleanupAt.set(seenAuthProofs, 0);
  replayCleanupSweeps = 0;
  stopReplaySweepTimer();
}

function timingSafeEqualHex32(aHex: string, bHex: string): boolean {
  if (aHex.length !== 64 || bHex.length !== 64) return false;
  if (MAC_SCRATCH_A.write(aHex, 0, 32, "hex") !== 32 || MAC_SCRATCH_B.write(bHex, 0, 32, "hex") !== 32) return false;
  return crypto.timingSafeEqual(MAC_SCRATCH_A, MAC_SCRATCH_B);
}

const hashBodyInput = (bodyText: string | Buffer): string =>
  crypto.createHash("sha256").update(Buffer.isBuffer(bodyText) ? bodyText : (bodyText || ""), Buffer.isBuffer(bodyText) ? undefined : "utf8" as any).digest("hex");

function signProofWithVersion(version: "v1" | "v2", token: string, method: string, path: string, bodyText: string | Buffer, factor: string, nonce: string): string {
  const payload = `${version}\n${method.toUpperCase()}\n${path}\n${factor}\n${nonce}\n${hashBodyInput(bodyText)}`;
  return crypto.createHmac("sha256", getAgentDerivedKeys(token).authKey).update(payload).digest("hex");
}

export const signAgentAuthProof = (input: { token: string; method: string; path: string; bodyText?: string | Buffer; ts: number; nonce: string }) =>
  signProofWithVersion("v1", input.token, input.method, input.path, input.bodyText || "", String(input.ts), input.nonce);

export const signAgentChallengeAuthProof = (input: { token: string; method: string; path: string; bodyText?: string | Buffer; challenge: string; nonce: string }) =>
  signProofWithVersion("v2", input.token, input.method, input.path, input.bodyText || "", input.challenge, input.nonce);

export function parseAgentAuthProof(raw: string | undefined | null) {
  const value = String(raw || "").trim();
  const legacy = V1_PROOF_RE.exec(value);
  if (legacy) return { version: "v1" as const, fingerprint: legacy[1].toLowerCase(), ts: Number(legacy[2]), nonce: legacy[3].toLowerCase(), sig: legacy[4].toLowerCase() };
  const challenge = V2_PROOF_RE.exec(value);
  return challenge ? { version: "v2" as const, fingerprint: challenge[1].toLowerCase(), challenge: challenge[2], nonce: challenge[3].toLowerCase(), sig: challenge[4].toLowerCase() } : null;
}

export function rememberEncryptedEnvelope(envelope: EncryptedEnvelope, nowMs?: number) {
  const mac = String(envelope.mac || "").trim().toLowerCase();
  if (!HEX_MAC_RE.test(mac)) throw new Error("Invalid MAC format");
  rememberOnce(seenEnvelopeMacs, mac, "Encrypted request replay detected", nowMs);
}

export const verifyAgentAuthProof = (input: { raw: string; candidateTokens: string[]; method: string; path: string; bodyText?: string | Buffer }) =>
  verifyAgentAuthProofDetails(input)?.token || null;

export function verifyAgentAuthProofDetails(input: {
  raw: string; candidateTokens: string[]; method: string; path: string; bodyText?: string | Buffer; nowMs?: number;
}): { token: string; version: "v1" | "v2" } | null {
  const proof = parseAgentAuthProof(input.raw);
  if (!proof) return null;
  const nowMs = input.nowMs ?? panelCryptoNowMs();
  if (proof.version === "v1" && (!Number.isFinite(proof.ts) || Math.abs(nowMs - proof.ts) > REPLAY_WINDOW_MS)) return null;
  if (proof.version === "v2" && !validateAgentAuthChallenge(proof.challenge)) return null;
  const token = findTokenByFingerprint(input.candidateTokens, proof.fingerprint);
  if (!token) return null;
  const expected = signProofWithVersion(proof.version, token, input.method, input.path, input.bodyText || "", proof.version === "v1" ? String(proof.ts) : proof.challenge, proof.nonce);
  if (!timingSafeEqualHex32(expected, proof.sig)) return null;
  if (proof.version === "v2") { if (!consumeAgentAuthChallenge(proof.challenge)) return null; }
  else rememberOnce(seenAuthProofs, `${proof.fingerprint}:${proof.ts}:${proof.nonce}:${proof.sig}`, "Agent auth replay detected");
  return { token, version: proof.version };
}

function writeTsScratch(ts: number) {
  TS_SCRATCH.writeUInt32BE(Math.floor(ts / 0x100000000) >>> 0, 0);
  TS_SCRATCH.writeUInt32BE(ts >>> 0, 4);
  return TS_SCRATCH;
}

function computeEnvelopeMac(macKey: crypto.KeyObject, iv: Buffer, ct: Buffer, ts: number): Buffer {
  return crypto.createHmac("sha256", macKey).update(V1_MAC_PREFIX).update(iv).update(ct).update(writeTsScratch(ts)).digest();
}

const finishCipher = (head: Buffer, tail: Buffer): Buffer => (tail.length === 0 ? head : Buffer.concat([head, tail]));

export function encryptJsonString(jsonText: string, token: string, options: { timestampMs?: number } = {}): EncryptedEnvelope {
  const keys = getAgentDerivedKeys(token);
  crypto.randomFillSync(IV_SCRATCH);
  const cipher = crypto.createCipheriv("aes-256-ctr", keys.encKey, IV_SCRATCH);
  const ct = finishCipher(cipher.update(jsonText, "utf8"), cipher.final());
  const ts = options.timestampMs ?? panelCryptoNowMs();
  return { v: 1, iv: IV_SCRATCH.toString("hex"), ct: ct.toString("hex"), mac: computeEnvelopeMac(keys.macKey, IV_SCRATCH, ct, ts).toString("hex"), ts };
}

export function encryptPayload(payload: any, token: string, options: { timestampMs?: number } = {}): EncryptedEnvelope {
  return encryptJsonString(JSON.stringify(payload), token, options);
}

export function decryptPayload(
  envelope: EncryptedEnvelope,
  token: string,
  options: { rememberReplay?: boolean; validateTimestamp?: boolean; nowMs?: number; skipEnvelopeValidation?: boolean; ctBuffer?: Buffer } = {},
): any {
  if (!options.skipEnvelopeValidation) {
    if (typeof envelope.iv !== "string" || !HEX_IV_RE.test(envelope.iv)) throw new Error("Invalid IV format");
    if (typeof envelope.mac !== "string" || !HEX_MAC_RE.test(envelope.mac)) throw new Error("Invalid MAC format");
  }
  let ct: Buffer;
  if (options.ctBuffer) {
    ct = options.ctBuffer;
  } else if (!options.skipEnvelopeValidation) {
    const decoded = decodeStrictHexBuffer(envelope.ct);
    if (!decoded) throw new Error("Invalid ciphertext format");
    ct = decoded;
  } else {
    ct = Buffer.from(envelope.ct, "hex");
  }
  const keys = getAgentDerivedKeys(token);
  if (IV_SCRATCH.write(envelope.iv, 0, IV_LEN, "hex") !== IV_LEN) throw new Error("Invalid IV length");
  const nowMs = options.nowMs ?? panelCryptoNowMs();
  if (options.validateTimestamp !== false && Math.abs(nowMs - envelope.ts) > REPLAY_WINDOW_MS) {
    throw new Error("Request timestamp out of window (replay protection)");
  }
  if (typeof envelope.mac !== "string" || MAC_SCRATCH_A.write(envelope.mac, 0, 32, "hex") !== 32) {
    throw new Error("Invalid MAC format");
  }
  const macExpected = computeEnvelopeMac(keys.macKey, IV_SCRATCH, ct, envelope.ts);
  if (macExpected.length !== 32 || !crypto.timingSafeEqual(macExpected, MAC_SCRATCH_A)) {
    throw new Error("MAC verification failed");
  }
  if (options.rememberReplay !== false) {
    rememberOnce(seenEnvelopeMacs, envelope.mac.toLowerCase(), "Encrypted request replay detected");
  }
  const decipher = crypto.createDecipheriv("aes-256-ctr", keys.encKey, IV_SCRATCH);
  return JSON.parse(finishCipher(decipher.update(ct), decipher.final()).toString("utf8"));
}

export function decryptPayloadWithCandidates(
  envelope: EncryptedEnvelope,
  tokens: string[],
  options: { validateTimestamp?: boolean; nowMs?: number; skipEnvelopeValidation?: boolean; ctBuffer?: Buffer } = {},
) {
  let lastError: Error | null = null;
  for (let i = 0; i < tokens.length; i += 1) {
    try { return { token: tokens[i], payload: decryptPayload(envelope, tokens[i], { ...options, rememberReplay: false }) }; }
    catch (err: any) { lastError = err instanceof Error ? err : new Error(String(err)); }
  }
  throw lastError || new Error("No token candidates available");
}
