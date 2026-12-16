import type { Request } from "express";
import * as db from "./db";
import { findTokenByFingerprint, parseAgentAuthProof, verifyAgentAuthProofDetails } from "./agentCrypto";
import { recordAuthenticatedAgentActivity } from "./agentActivity";

export const AGENT_AUTH_RESULT_HEADER = "X-JustForward-Agent-Auth-Result";
export const AGENT_AUTH_RESULT_ACCEPTED = "accepted";
export const AGENT_AUTH_RESULT_REJECTED = "rejected";

const HEX64_RE = /^[a-f0-9]{64}$/;
const installationIdFrom = (req: Request) => typeof (req as any).agentInstallationId === "string" && HEX64_RE.test((req as any).agentInstallationId) ? (req as any).agentInstallationId as string : undefined;

export const getResolvedAgentToken = (req: Request): string | undefined => (req as any).agentToken || undefined;
export const hasClocklessAgentAuth = (req: Request) => (req as any).agentAuthVersion === "v2";
export const hasVerifiedAgentAuthProof = (req: Request) => (req as any).agentAuthVersion === "v1" || (req as any).agentAuthVersion === "v2";
export const hasSignedAgentAuthAttempt = (req: Request) => (req as any).agentSignedAuthAttempted === true;

export function getAgentAuthRequestPath(req: Request) {
  const base = String(req.baseUrl || "").replace(/\/+$/, ""), p = String(req.path || "");
  if (!base) return p || "/";
  return p ? `${base}${p.startsWith("/") ? p : `/${p}`}` : base;
}

export async function getAgentHostFromRequest(req: Request, options: { recordActivity?: boolean } = {}) {
  const token = getResolvedAgentToken(req);
  if (!token) return null;
  const host = await db.getHostByAgentToken(token, installationIdFrom(req));
  if (host && options.recordActivity !== false) recordAuthenticatedAgentActivity((host as any).id);
  return host;
}

export async function getAgentHostIdentityFromRequest(req: Request) {
  const token = getResolvedAgentToken(req);
  if (!token) return null;
  const host = await db.getAgentAuthHostIdentity(token, { installationId: installationIdFrom(req) });
  if (host) recordAuthenticatedAgentActivity((host as any).id);
  return host;
}

export async function getAgentPresenceHostFromRequest(req: Request) {
  const token = getResolvedAgentToken(req);
  if (!token) return null;
  const identity = await db.getAgentAuthHostIdentity(token, { installationId: installationIdFrom(req) });
  return identity ? db.getHostAgentPresenceById(identity.id) : null;
}

export const getCandidateAgentTokens = () => db.getAgentAuthTokenCandidates();

export async function resolveAgentTokenFromAuthorization(req: Request, bodyText: string | Buffer = "", nowMs?: number, challengeBodyText: string | Buffer = bodyText) {
  const auth = req.headers.authorization;
  if (!auth?.startsWith("Bearer ")) return null;
  const cred = auth.substring(7).trim();
  if (!cred) return null;
  if (!cred.startsWith("v1.") && !cred.startsWith("v2.")) {
    if (cred.length > 256) throw new Error("Invalid Agent auth proof");
    if (await db.isKnownAgentAuthToken(cred) || await db.isKnownAgentAuthToken(cred, { force: true })) return cred;
    throw new Error("Invalid Agent auth proof");
  }
  (req as any).agentSignedAuthAttempted = true;
  if (cred.length > 512) return null;
  const proof = parseAgentAuthProof(cred);
  if (!proof) return null;
  const verifyCandidate = (candidate: string) => {
    const verified = verifyAgentAuthProofDetails({
      raw: cred, candidateTokens: [candidate], method: req.method, path: getAgentAuthRequestPath(req),
      bodyText: cred.startsWith("v2.") ? challengeBodyText : bodyText, nowMs,
    });
    if (verified) (req as any).agentAuthVersion = verified.version;
    return verified?.token || null;
  };
  const cachedTokens = await getCandidateAgentTokens();
  const cachedCandidate = findTokenByFingerprint(cachedTokens, proof.fingerprint);
  if (cachedCandidate) return verifyCandidate(cachedCandidate);
  const refreshedCandidate = findTokenByFingerprint(await db.getAgentAuthTokenCandidates({ force: true }), proof.fingerprint);
  return refreshedCandidate ? verifyCandidate(refreshedCandidate) : null;
}
