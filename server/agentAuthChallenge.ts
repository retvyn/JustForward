import crypto from "node:crypto";
import { performance } from "node:perf_hooks";
import { createLazySweep } from "./boundedCache";

const PAYLOAD_BYTES = 32, CHALLENGE_BYTES = 64, VALIDITY_MS = 600_000, FUTURE_TOLERANCE_MS = 1_000, CLEANUP_INTERVAL_MS = 10_000, MAX_ENTRIES = 100_000;
const MAC_PREFIX = Buffer.from("justforward-agent-challenge-v2\n"), challengeSecret = crypto.createSecretKey(crypto.randomBytes(32)), consumed = new Map<string, number>();
const macScratch = Buffer.allocUnsafe(MAC_PREFIX.length + PAYLOAD_BYTES); MAC_PREFIX.copy(macScratch, 0);
let cleanupAt = 0, maxExpiry = 0, isMonotone = true;
const sweep = createLazySweep(60_000, () => !consumed.size, () => pruneExpired(performance.now()));
function pruneExpired(nowMs: number) {
  if (isMonotone) { for (const [k, exp] of consumed) { if (exp > nowMs) break; consumed.delete(k); } }
  else {
    let prev = 0, stillMono = true, nextMax = 0;
    for (const [k, exp] of consumed) { if (exp <= nowMs) { consumed.delete(k); continue; } if (exp < prev) stillMono = false; prev = exp; if (exp > nextMax) nextMax = exp; }
    maxExpiry = nextMax; isMonotone = stillMono;
  }
  if (!consumed.size) { maxExpiry = 0; isMonotone = true; }
  sweep.sync();
}
const challengeMac = (payload: Buffer) => { payload.copy(macScratch, MAC_PREFIX.length, 0, PAYLOAD_BYTES); return crypto.createHmac("sha256", challengeSecret).update(macScratch).digest(); };
const decodeChallenge = (value: string) => { if (value.length < 80 || value.length > 100 || !/^[A-Za-z0-9_-]+$/.test(value)) return null; try { const buf = Buffer.from(value, "base64url"); return buf.length === CHALLENGE_BYTES && buf.toString("base64url") === value ? buf : null; } catch { return null; } };
export function issueAgentAuthChallenge(nowMs = performance.now()) {
  const out = Buffer.allocUnsafe(CHALLENGE_BYTES), ms = Math.max(0, Math.floor(nowMs));
  out.writeUInt32BE(Math.floor(ms / 0x100000000), 0); out.writeUInt32BE(ms >>> 0, 4);
  crypto.randomFillSync(out, 8, 24); challengeMac(out).copy(out, PAYLOAD_BYTES); return out.toString("base64url");
}
function parseValidChallengeIssuedAt(challenge: string, nowMs: number): number | null {
  const buf = decodeChallenge(challenge); if (!buf || !crypto.timingSafeEqual(buf.subarray(PAYLOAD_BYTES), challengeMac(buf))) return null;
  const issuedAt = buf.readUInt32BE(0) * 0x100000000 + buf.readUInt32BE(4), age = nowMs - issuedAt;
  return age >= -FUTURE_TOLERANCE_MS && age <= VALIDITY_MS ? issuedAt : null;
}
export const validateAgentAuthChallenge = (challenge: string, nowMs = performance.now()) => parseValidChallengeIssuedAt(challenge, nowMs) !== null;
export function consumeAgentAuthChallenge(challenge: string, nowMs = performance.now()) {
  const issuedAt = parseValidChallengeIssuedAt(challenge, nowMs); if (issuedAt === null) return false;
  if (nowMs >= cleanupAt || cleanupAt - nowMs > CLEANUP_INTERVAL_MS) { cleanupAt = nowMs + CLEANUP_INTERVAL_MS; pruneExpired(nowMs); }
  if ((consumed.get(challenge) || 0) > nowMs) return false;
  if (consumed.size >= MAX_ENTRIES) { cleanupAt = nowMs + CLEANUP_INTERVAL_MS; pruneExpired(nowMs); if (consumed.size >= MAX_ENTRIES) return false; }
  const exp = Math.max(nowMs, issuedAt) + VALIDITY_MS + 1;
  if (exp < maxExpiry) isMonotone = false; else maxExpiry = exp;
  consumed.set(challenge, exp); sweep.sync(); return true;
}
export const issueAgentAuthChallenges = (countValue: unknown) => Array.from({ length: Math.min(32, Math.max(1, Number.parseInt(String(countValue || "16"), 10) || 16)) }, () => issueAgentAuthChallenge());
export const resetAgentAuthChallengesForTests = () => { consumed.clear(); cleanupAt = 0; maxExpiry = 0; isMonotone = true; sweep.stop(); };
