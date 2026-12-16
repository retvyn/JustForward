import type { Request, Response, NextFunction } from "express";
import * as db from "./db";
import { decodeEncryptedEnvelope, decryptPayload, decryptPayloadWithCandidates, encryptJsonString, encryptPayload, rememberEncryptedEnvelope } from "./agentCrypto";
import {
  AGENT_AUTH_RESULT_ACCEPTED, AGENT_AUTH_RESULT_HEADER, AGENT_AUTH_RESULT_REJECTED,
  getCandidateAgentTokens, hasClocklessAgentAuth, hasSignedAgentAuthAttempt, hasVerifiedAgentAuthProof, resolveAgentTokenFromAuthorization,
} from "./agentAuth";
import { panelCryptoNowMs } from "./panelClock";
import { appendPanelLog } from "./_core/panelLogger";
import { pruneMapEntries, setBoundedMapValue } from "./boundedCache";
import { databaseHealth } from "./databaseHealthState";
import { normalizeRoutePath } from "./routePath";
import { registerDatabaseCloseHook } from "./dbRuntime";

export const AGENT_TUNNEL_PATHS: ReadonlySet<string> = new Set([
  "/api/agent/register", "/api/agent/heartbeat", "/api/agent/presence",
  "/api/agent/selftest-pull", "/api/agent/selftest-result",
  "/api/agent/looking-glass-result", "/api/agent/looking-glass-progress",
  "/api/agent/iperf3-result", "/api/agent/link-speed-claim", "/api/agent/link-speed-result",
  "/api/agent/traffic", "/api/agent/tcping",
  "/api/agent/protocol-block", "/api/agent/rule-status", "/api/agent/rule-status-batch",
  "/api/agent/panel-url-verify", "/api/agent/panel-url-status",
]);

const failureLogAt = new Map<string, number>();
registerDatabaseCloseHook(() => failureLogAt.clear());
setInterval(() => pruneMapEntries(failureLogAt, (at) => Date.now() - at >= 3_600_000), 600_000).unref?.();

const FAILURE_CATEGORIES: ReadonlyArray<readonly [string[], string]> = [
  [["timestamp out of window"], "timestamp-out-of-window"], [["mac verification failed"], "mac-verification-failed"],
  [["replay detected"], "replay-detected"], [["invalid agent auth proof"], "invalid-auth-proof"],
  [["invalid iv"], "invalid-envelope"], [["no token candidates"], "no-token-candidates"], [["unexpected token", "json"], "invalid-payload"],
];

function logRejection(req: Request, stage: string, error?: unknown) {
  const msg = String(error instanceof Error ? error.message : error || "").toLowerCase();
  const cat = FAILURE_CATEGORIES.find(([ms]) => ms.some((m) => msg.includes(m)))?.[1] ?? "unauthorized";
  const method = String(req.method || "?").toUpperCase(), p = String(req.path || "/").replace(/[\r\n\t]+/g, " ").slice(0, 96);
  const key = `${method}:${p}:${stage}:${cat}`, now = Date.now();
  if (now - (failureLogAt.get(key) || 0) < 300_000) return;
  setBoundedMapValue(failureLogAt, key, now, 2048);
  appendPanelLog("warn", `[AgentAuth] rejected method=${method} path=${p} stage=${stage} reason=${cat} signed=${hasSignedAgentAuthAttempt(req)} verified=${hasVerifiedAgentAuthProof(req)}`);
}

export const getAgentTunneledPath = (req: Request) => ((req as any).agentTunneledPath ? String((req as any).agentTunneledPath) : "");

export async function agentEncryptionMiddleware(req: Request, res: Response, next: NextFunction) {
  if ((req as any).agentToken) return next();
  const decodedEnvelope = decodeEncryptedEnvelope(req.body);
  if (!decodedEnvelope) {
    logRejection(req, "envelope", "Encrypted communication required");
    res.setHeader(AGENT_AUTH_RESULT_HEADER, AGENT_AUTH_RESULT_REJECTED);
    res.status(401).json({ error: "Encrypted communication required", hint: "Please upgrade your Agent." });
    return;
  }
  const ctBuffer = decodedEnvelope.ctBuffer;
  const rawBody: string | Buffer = Buffer.isBuffer((req as any).rawBodyBuffer) ? (req as any).rawBodyBuffer : JSON.stringify(req.body);
  const isSync = normalizeRoutePath(req.path) === "/api/sync", nowMs = panelCryptoNowMs();
  let token: string | null = null, payload: any = null, stage = "resolve-token";

  try {
    token = await resolveAgentTokenFromAuthorization(req, rawBody, nowMs);
    if (token) {
      if (hasVerifiedAgentAuthProof(req)) res.setHeader(AGENT_AUTH_RESULT_HEADER, AGENT_AUTH_RESULT_ACCEPTED);
      stage = "decrypt-authorized";
      payload = decryptPayload(req.body, token, { validateTimestamp: !hasClocklessAgentAuth(req), nowMs, skipEnvelopeValidation: true, ctBuffer });
    } else if (hasSignedAgentAuthAttempt(req)) {
      stage = "verify-proof"; throw new Error("Invalid Agent auth proof");
    } else {
      let resolved;
      try { stage = "decrypt-candidates"; resolved = decryptPayloadWithCandidates(req.body, await getCandidateAgentTokens(), { nowMs, skipEnvelopeValidation: true, ctBuffer }); }
      catch { stage = "refresh-token-candidates"; resolved = decryptPayloadWithCandidates(req.body, await db.getAgentAuthTokenCandidates({ force: true }), { nowMs, skipEnvelopeValidation: true, ctBuffer }); }
      ({ token, payload } = resolved);
      rememberEncryptedEnvelope(req.body);
    }
  } catch (err: any) {
    if (databaseHealth.unavailable(err)) { next(err); return; }
    const message = String(err?.message || "Unauthorized");
    logRejection(req, stage, message);
    res.setHeader(AGENT_AUTH_RESULT_HEADER, hasVerifiedAgentAuthProof(req) ? AGENT_AUTH_RESULT_ACCEPTED : AGENT_AUTH_RESULT_REJECTED);
    res.status(401).json({ error: "Unauthorized", message, ...(message.toLowerCase().includes("mac verification failed") ? { hint: "Agent Token 与当前面板不匹配，或面板地址/反代指向了另一个 JustForward 实例。" } : {}) });
    return;
  }
  if (!token) {
    logRejection(req, "resolve-token", "No token candidates available");
    res.setHeader(AGENT_AUTH_RESULT_HEADER, AGENT_AUTH_RESULT_REJECTED);
    res.status(401).json({ error: "Unauthorized" });
    return;
  }
  try {
    res.setHeader(AGENT_AUTH_RESULT_HEADER, AGENT_AUTH_RESULT_ACCEPTED);
    req.body = payload; (req as any).agentToken = token; (req as any).agentInstallationId = payload?.installationId;
    const rawPath = String(req.body?.path || "").trim();
    const tunneledPath = isSync && AGENT_TUNNEL_PATHS.has(rawPath) ? rawPath : "";
    if (isSync && !tunneledPath) { res.status(400).json({ error: "Invalid encrypted request" }); return; }
    if (tunneledPath) { (req as any).agentTunneledPath = tunneledPath; req.body = req.body?.payload ?? {}; }
  } catch (err: any) {
    logRejection(req, "payload", err);
    res.status(400).json({ error: "Decryption failed", message: err?.message });
    return;
  }

  const tokenForResp = token;
  res.setHeader("X-JustForward-Panel-Time", String(panelCryptoNowMs()));
  const originalJson = res.json.bind(res);
  (res as any).sendPreSerializedAgentJson = (jsonText: string) => {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    return originalJson(encryptJsonString(jsonText, tokenForResp));
  };
  res.json = (body?: any) => {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    return originalJson(encryptPayload(body, tokenForResp));
  };
  next();
}
