import crypto from "node:crypto";
import { performance } from "node:perf_hooks";

const PAYLOAD_BYTES = 32;
const CHALLENGE_BYTES = 64;
const VALIDITY_MS = 10 * 60 * 1000;
const FUTURE_TOLERANCE_MS = 1_000;
const CLEANUP_INTERVAL_MS = 10_000;
const MAX_ENTRIES = 100_000;
const MAC_PREFIX = Buffer.from("justforward-agent-challenge-v2\n");
const challengeSecret = crypto.createSecretKey(crypto.randomBytes(32));
const consumed = new Map<string, number>();
let cleanupAt = 0;
let sweepTimer: ReturnType<typeof setInterval> | null = null;

const stopSweepTimer = () => { if (sweepTimer) { clearInterval(sweepTimer); sweepTimer = null; } };
const pruneExpired = (nowMs: number) => {
  for (const [k, exp] of consumed) if (exp <= nowMs) consumed.delete(k);
  if (consumed.size === 0) stopSweepTimer();
};
const ensureSweepTimer = () => {
  if (sweepTimer) return;
  sweepTimer = setInterval(() => pruneExpired(performance.now()), 60_000);
  sweepTimer.unref?.();
};

const challengeMac = (payload: Buffer) => crypto.createHmac("sha256", challengeSecret).update(MAC_PREFIX).update(payload).digest();

function decodeChallenge(value: string) {
  if (!/^[A-Za-z0-9_-]{80,100}$/.test(value)) return null;
  try {
    const buf = Buffer.from(value, "base64url");
    return buf.length === CHALLENGE_BYTES && buf.toString("base64url") === value ? buf : null;
  } catch { return null; }
}

export function issueAgentAuthChallenge(nowMs = performance.now()) {
  const payload = Buffer.allocUnsafe(PAYLOAD_BYTES);
  const ms = Math.max(0, Math.floor(nowMs));
  payload.writeUInt32BE(Math.floor(ms / 0x100000000), 0);
  payload.writeUInt32BE(ms >>> 0, 4);
  crypto.randomFillSync(payload, 8, 24);
  return Buffer.concat([payload, challengeMac(payload)]).toString("base64url");
}

function parseValidChallengeIssuedAt(challenge: string, nowMs: number): number | null {
  const buf = decodeChallenge(challenge);
  if (!buf) return null;
  const payload = buf.subarray(0, PAYLOAD_BYTES);
  if (!crypto.timingSafeEqual(buf.subarray(PAYLOAD_BYTES), challengeMac(payload))) return null;
  const issuedAt = payload.readUInt32BE(0) * 0x100000000 + payload.readUInt32BE(4);
  const age = nowMs - issuedAt;
  return age >= -FUTURE_TOLERANCE_MS && age <= VALIDITY_MS ? issuedAt : null;
}

export function validateAgentAuthChallenge(challenge: string, nowMs = performance.now()) {
  return parseValidChallengeIssuedAt(challenge, nowMs) !== null;
}

export function consumeAgentAuthChallenge(challenge: string, nowMs = performance.now()) {
  const issuedAt = parseValidChallengeIssuedAt(challenge, nowMs);
  if (issuedAt === null) return false;
  if (nowMs >= cleanupAt || cleanupAt - nowMs > CLEANUP_INTERVAL_MS) { cleanupAt = nowMs + CLEANUP_INTERVAL_MS; pruneExpired(nowMs); }
  if ((consumed.get(challenge) || 0) > nowMs) return false;
  if (consumed.size >= MAX_ENTRIES) {
    cleanupAt = nowMs + CLEANUP_INTERVAL_MS; pruneExpired(nowMs);
    if (consumed.size >= MAX_ENTRIES) return false;
  }
  consumed.set(challenge, Math.max(nowMs, issuedAt) + VALIDITY_MS + 1);
  ensureSweepTimer();
  return true;
}

export const issueAgentAuthChallenges = (countValue: unknown) =>
  Array.from({ length: Math.min(32, Math.max(1, Number.parseInt(String(countValue || "16"), 10) || 16)) }, () => issueAgentAuthChallenge());

export const getAgentAuthChallengeStats = () => ({ consumed: consumed.size, sweepTimerActive: sweepTimer !== null });
export function resetAgentAuthChallengesForTests() { consumed.clear(); cleanupAt = 0; stopSweepTimer(); }
