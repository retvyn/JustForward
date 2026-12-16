import { Router, type Request, type Response, type NextFunction } from "express";
import * as db from "./db";
import { AGENT_VERSION, readGithubAccelerator } from "./_core/systemRouter";
import { isReleaseSemver } from "../shared/versions";
import { appendPanelLog } from "./_core/panelLogger";
import { generateInstallScript } from "./agentInstallScripts";
import { clearAgentUninstallTombstone, getAgentUninstallTombstoneTokens, hasAgentUninstallTombstones, registerAgentEventClient, resolveAgentUninstallTombstoneByFingerprint, resolveAgentUninstallTombstoneByToken, supersedeAgentEventClient, type AgentUninstallTombstoneInfo } from "./agentEvents";
import { agentInstallationGate, agentSupersededResponse, claimAgentInstallation, normalizeAgentInstallationId } from "./agentInstallation";
import { AGENT_TUNNEL_PATHS, agentEncryptionMiddleware, getAgentTunneledPath } from "./agentEncryptionMiddleware";
import { hasAgentVersionChanged, isAgentUpgradeTargetSatisfied, supportsAgentFeature } from "./agentRouteUtils";
import { resolvePanelUrl } from "./agentPanelUrl";
import { decryptPayload, decryptPayloadWithCandidates, encryptPayload, isEncryptedEnvelope, parseAgentAuthProof, rememberEncryptedEnvelope, verifyAgentAuthProofDetails, type EncryptedEnvelope } from "./agentCrypto";
import { AGENT_AUTH_RESULT_ACCEPTED, AGENT_AUTH_RESULT_HEADER, AGENT_AUTH_RESULT_REJECTED, getAgentAuthRequestPath, getResolvedAgentToken, hasClocklessAgentAuth, hasSignedAgentAuthAttempt, hasVerifiedAgentAuthProof, resolveAgentTokenFromAuthorization } from "./agentAuth";
import { normalizeAgentText } from "./agentInputValidation";
import { mergeAgentReportedAddress } from "./agentAddressState";
import { registerAgentStatusRoutes } from "./agentStatusRoutes";
import { registerAgentSelfTestRoutes } from "./agentSelfTestRoutes";
import { registerAgentReportRoutes } from "./agentReportRoutes";
import { invalidateAgentDesiredStateCache, registerAgentHeartbeatRoute, resetAgentRuntimeStateForRecovery } from "./agentHeartbeatRoute";
import { handleHostAddressChanged } from "./hostAddressRuntime";
import { recordAuthenticatedAgentActivity } from "./agentActivity";
import { issueAgentAuthChallenges } from "./agentAuthChallenge";
import { panelCryptoNowMs } from "./panelClock";
import { observePresenceCapableHostActivity } from "./agentFastLiveness";
import { updateHostOccupiedPorts } from "./hostOccupiedPorts";
import { pruneMapEntries, setBoundedMapValue } from "./boundedCache";
import { databaseHealth, isDatabaseBusyError } from "./databaseHealthState";
import { normalizeRoutePath } from "./routePath";
import { registerDatabaseCloseHook } from "./dbRuntime";

const agentRouter = Router();
const agentApiRouter = Router();
const VERBOSE_EVENTS = /^(1|true|yes|on)$/i.test(String(process.env.JUSTFORWARD_VERBOSE_AGENT_EVENTS || ""));
const streamAuthLogCache = new Map<string, number>();
registerDatabaseCloseHook(() => streamAuthLogCache.clear());
setInterval(() => pruneMapEntries(streamAuthLogCache, (at) => Date.now() - at >= 3_600_000), 600_000).unref?.();

agentRouter.use((_req, res, next) => { res.setHeader("X-JustForward-Agent-Auth", "challenge-v2"); next(); });
agentRouter.get("/api/agent/auth-challenge", (req, res) => { res.setHeader("Cache-Control", "no-store, max-age=0"); res.json({ v: 2, challenges: issueAgentAuthChallenges(req.query.count) }); });

const errMsg = (e: unknown) => (e instanceof Error ? e.message : String(e || "Unknown error"));
const isAuthErr = (e: unknown, msg = errMsg(e)) => e instanceof SyntaxError || /invalid agent auth proof|mac verification failed|request timestamp out of window|encrypted request replay detected|no token candidates available|invalid iv (?:length|format)|invalid mac format|invalid ciphertext format/i.test(msg);
const shouldLogAuth = (msg: string) => { const now = Date.now(), k = msg.toLowerCase(); if (now - (streamAuthLogCache.get(k) || 0) < 300_000) return false; setBoundedMapValue(streamAuthLogCache, k, now, 2048); return true; };

function setSseHeaders(res: Response, conn: "keep-alive" | "close") {
  res.setHeader("Content-Type", "text/event-stream; charset=utf-8"); res.setHeader("Cache-Control", "no-cache, no-transform");
  res.setHeader("X-Accel-Buffering", "no"); res.setHeader("Connection", conn); res.setHeader("X-JustForward-Panel-Time", String(panelCryptoNowMs()));
}
function writeUninstallStream(res: Response, token: string, reason = "host-deleted") {
  if (res.destroyed || res.writableEnded) return;
  res.setHeader(AGENT_AUTH_RESULT_HEADER, AGENT_AUTH_RESULT_ACCEPTED); res.status(200); setSseHeaders(res, "close");
  res.end(`event: message\ndata: ${JSON.stringify(encryptPayload({ type: "agent-uninstall", data: { requested: true, reason } }, token))}\n\n`);
}
const tombstoneResp = (p: string, t: AgentUninstallTombstoneInfo) =>
  p === "/api/agent/register" ? { success: true, hostId: t.hostId, message: "Host registered" }
  : p === "/api/agent/presence" ? { success: true, presence: false, presenceSupported: false, agentUninstall: { requested: true, reason: t.reason } }
  : { success: true, actions: [], selfTests: [], nextInterval: 300, requestLocalState: false, compactReports: true, presenceSupported: false, agentUninstall: { requested: true, reason: t.reason } };

async function rejectIfHostExists(token: string) { if (!await db.getHostAgentIdentityByToken(token)) return false; clearAgentUninstallTombstone(token); return true; }

async function authTombstone(req: Request, opts: { bodyText?: string; challengeBodyText?: string; envelope?: EncryptedEnvelope | null; nowMs?: number } = {}) {
  const nowMs = opts.nowMs ?? panelCryptoNowMs();
  if (!hasAgentUninstallTombstones(nowMs)) return null;
  const auth = String(req.headers.authorization || "");
  if (auth.startsWith("Bearer ")) {
    const cred = auth.substring(7).trim(); if (!cred) return null;
    if (cred.startsWith("v1.") || cred.startsWith("v2.")) {
      const proof = parseAgentAuthProof(cred); if (!proof) return null;
      const tomb = resolveAgentUninstallTombstoneByFingerprint(proof.fingerprint, nowMs);
      if (!tomb || await rejectIfHostExists(tomb.token)) return null;
      const v = verifyAgentAuthProofDetails({ raw: cred, candidateTokens: [tomb.token], method: req.method, path: getAgentAuthRequestPath(req), bodyText: proof.version === "v2" ? (opts.challengeBodyText ?? opts.bodyText ?? "") : (opts.bodyText ?? ""), nowMs });
      if (!v) return null;
      (req as any).agentAuthVersion = v.version;
      return { tombstone: tomb, payload: opts.envelope ? decryptPayload(opts.envelope, tomb.token, { validateTimestamp: v.version !== "v2", nowMs }) : null };
    }
    const tomb = resolveAgentUninstallTombstoneByToken(cred, nowMs);
    if (!tomb || await rejectIfHostExists(tomb.token)) return null;
    return { tombstone: tomb, payload: opts.envelope ? decryptPayload(opts.envelope, tomb.token, { validateTimestamp: true, nowMs }) : null };
  }
  if (!opts.envelope) return null;
  const tokens = getAgentUninstallTombstoneTokens(nowMs); if (!tokens.length) return null;
  const res = decryptPayloadWithCandidates(opts.envelope, tokens, { nowMs });
  if (await rejectIfHostExists(res.token)) return null;
  const tomb = resolveAgentUninstallTombstoneByToken(res.token, nowMs); if (!tomb) return null;
  rememberEncryptedEnvelope(opts.envelope);
  return { tombstone: tomb, payload: res.payload };
}

async function encryptWithTombstone(req: Request, res: Response, next: NextFunction) {
  if (!(req as any).agentToken && isEncryptedEnvelope(req.body) && hasAgentUninstallTombstones()) {
    try {
      const raw = JSON.stringify(req.body), matched = await authTombstone(req, { bodyText: raw, challengeBodyText: raw, envelope: req.body, nowMs: panelCryptoNowMs() });
      if (matched) {
        const rp = getAgentAuthRequestPath(req), isSync = rp === "/api/sync", lp = isSync ? String(matched.payload?.path || "").trim() : rp;
        if (isSync && !AGENT_TUNNEL_PATHS.has(lp)) { res.status(400).json({ error: "Invalid encrypted request" }); return; }
        res.setHeader(AGENT_AUTH_RESULT_HEADER, AGENT_AUTH_RESULT_ACCEPTED); res.setHeader("X-JustForward-Panel-Time", String(panelCryptoNowMs()));
        res.setHeader("Content-Type", "application/json; charset=utf-8");
        res.json(encryptPayload(tombstoneResp(lp, matched.tombstone), matched.tombstone.token)); return;
      }
    } catch {}
  }
  return agentEncryptionMiddleware(req, res, next);
}

async function openEventStream(input: { res: Response; token: string; agentVersion?: string | null; installationId?: unknown }) {
  const release = await agentInstallationGate.acquire(input.token);
  try {
    const { res, token } = input, installId = normalizeAgentInstallationId(input.installationId);
    const host = await db.getHostByAgentToken(token, installId || undefined);
    if (!host) {
      const tomb = resolveAgentUninstallTombstoneByToken(token);
      if (tomb) { writeUninstallStream(res, tomb.token, tomb.reason); return; }
      res.status(401).json({ error: "Invalid token" }); return;
    }
    const ver = normalizeAgentText(input.agentVersion, 64);
    if ((host as any).agentInstallationId && (host as any).agentInstallationId !== installId) {
      res.status(200); setSseHeaders(res, "close");
      res.end(`event: message\ndata: ${JSON.stringify(encryptPayload({ type: "agent-superseded", data: agentSupersededResponse }, token))}\n\n`); return;
    }
    const wasOnline = !!host.isOnline && db.isFreshHostHeartbeat(host.lastHeartbeat);
    recordAuthenticatedAgentActivity(host.id); observePresenceCapableHostActivity(host.id);
    if (ver) {
      const prev = (host as any).agentVersion;
      await db.updateHostHeartbeat(host.id, { agentVersion: ver } as any);
      if (hasAgentVersionChanged(prev, ver)) { invalidateAgentDesiredStateCache(host.id); appendPanelLog("info", `[AgentUpgrade] host=${host.id} version=${String(prev || "-")} -> ${ver}; desired state marked for resync`); }
      if (supportsAgentFeature(ver, "2.2.178") && !supportsAgentFeature(prev, "2.2.178")) await resetAgentRuntimeStateForRecovery(host.id, "agent-firewall-counter-upgrade");
      if (supportsAgentFeature(ver, "2.2.127") && !supportsAgentFeature(prev, "2.2.127")) await resetAgentRuntimeStateForRecovery(host.id, "agent-protocol-guard-backend-upgrade");
      const defT = isReleaseSemver(AGENT_VERSION) ? AGENT_VERSION : "", reqT = (host as any).agentUpgradeTargetVersion || defT;
      if ((host as any).agentUpgradeRequested && reqT && isAgentUpgradeTargetSatisfied(ver, reqT, defT || undefined)) await db.clearHostAgentUpgradeRequest(host.id);
      if (!wasOnline) await resetAgentRuntimeStateForRecovery(host.id, "agent-reconnected");
    }
    if (res.destroyed || res.writableEnded) return;
    res.status(200); setSseHeaders(res, "keep-alive"); res.flushHeaders?.(); res.socket?.setKeepAlive?.(true, 30_000); res.socket?.setNoDelay?.(true);
    const stream = registerAgentEventClient(host.id, token, res, { heartbeatIntervalMs: 25_000 });
    if (VERBOSE_EVENTS) { console.info(`[AgentEvent] host=${host.id} connected${ver ? ` version=${ver}` : ""}`); stream.onClose(() => console.info(`[AgentEvent] host=${host.id} disconnected`)); }
    stream.writeEvent("ready", { success: true });
  } finally { release(); }
}

agentRouter.use("/api/agent", (req, res, next) => (req.method === "POST" ? encryptWithTombstone(req, res, next) : next()));
agentRouter.post("/api/sync", encryptWithTombstone, (req, res, next) => {
  const tp = getAgentTunneledPath(req);
  if (!tp) { res.status(400).json({ error: "Invalid encrypted request" }); return; }
  req.url = tp; (agentApiRouter as any).handle(req, res, next);
});

agentApiRouter.use(async (req, res, next) => {
  const token = getResolvedAgentToken(req); if (!token) { next(); return; }
  const reg = normalizeRoutePath(req.path) === "/api/agent/register", release = await agentInstallationGate.acquire(token, reg);
  if (res.destroyed || res.writableEnded) { release(); return; }
  res.once("finish", release); res.once("close", release);
  try {
    if (!reg) {
      const iid = normalizeAgentInstallationId((req as any).agentInstallationId);
      const host = await db.getAgentAuthHostIdentity(token, { installationId: iid || undefined });
      if (host?.agentInstallationId && host.agentInstallationId !== iid) { res.json(agentSupersededResponse); return; }
    }
    next();
  } catch (err) { release(); next(err); }
});

agentRouter.get("/api/stream", async (req, res, next) => {
  try {
    const nowMs = panelCryptoNowMs(), rawEnv = String(req.query.e || ""), env = rawEnv ? JSON.parse(rawEnv) : null;
    if (!isEncryptedEnvelope(env)) { res.setHeader(AGENT_AUTH_RESULT_HEADER, AGENT_AUTH_RESULT_REJECTED); res.status(401).json({ error: "Unauthorized" }); return; }
    let proofToken: string | null = null, proofErr: unknown = null;
    try { proofToken = await resolveAgentTokenFromAuthorization(req, "", nowMs, rawEnv); } catch (e) { proofErr = e; }
    const tryTomb = async () => { const m = await authTombstone(req, { bodyText: "", challengeBodyText: rawEnv, envelope: env, nowMs }); if (!m) return false; writeUninstallStream(res, m.tombstone.token, m.tombstone.reason); return true; };
    let token: string, payload: any;
    if (proofToken) {
      token = proofToken; if (hasVerifiedAgentAuthProof(req)) res.setHeader(AGENT_AUTH_RESULT_HEADER, AGENT_AUTH_RESULT_ACCEPTED);
      payload = decryptPayload(env, token, { validateTimestamp: !hasClocklessAgentAuth(req), nowMs });
    } else if (proofErr || hasSignedAgentAuthAttempt(req)) {
      if (await tryTomb()) return;
      throw proofErr || new Error("Invalid Agent auth proof");
    } else {
      let resolved: { token: string; payload: any } | null = null, lastErr: unknown = null;
      for (const force of [false, true]) { try { resolved = decryptPayloadWithCandidates(env, await db.getAgentAuthTokenCandidates(force ? { force: true } : undefined), { nowMs }); break; } catch (e) { lastErr = e; } }
      if (!resolved) { if (await tryTomb()) return; throw lastErr || new Error("No token candidates available"); }
      ({ token, payload } = resolved); rememberEncryptedEnvelope(env);
    }
    res.setHeader(AGENT_AUTH_RESULT_HEADER, AGENT_AUTH_RESULT_ACCEPTED);
    await openEventStream({ res, token, agentVersion: payload?.agentVersion, installationId: payload?.installationId });
  } catch (err) {
    const msg = errMsg(err);
    if (isAuthErr(err, msg)) {
      const ok = hasVerifiedAgentAuthProof(req);
      if (shouldLogAuth(msg)) appendPanelLog("warn", `${ok ? "[Agent Stream] rejected stream envelope after verified Agent proof: " : "[Agent Stream] rejected encrypted stream request: "}${msg}`);
      res.setHeader(AGENT_AUTH_RESULT_HEADER, ok ? AGENT_AUTH_RESULT_ACCEPTED : AGENT_AUTH_RESULT_REJECTED);
      res.status(401).json({ error: "Unauthorized", message: msg }); return;
    }
    if (isDatabaseBusyError(err) || databaseHealth.unavailable(err)) { next(err); return; }
    console.error("[Agent Stream] Error:", err); res.status(500).json({ error: "Internal server error" });
  }
});

agentRouter.get("/api/agent/events", async (req, res, next) => {
  try {
    const nowMs = panelCryptoNowMs(), token = await resolveAgentTokenFromAuthorization(req, "", nowMs).catch(() => null);
    if (!token) {
      const m = await authTombstone(req, { bodyText: "", challengeBodyText: "", nowMs });
      if (m) { writeUninstallStream(res, m.tombstone.token, m.tombstone.reason); return; }
      res.setHeader(AGENT_AUTH_RESULT_HEADER, AGENT_AUTH_RESULT_REJECTED); res.status(401).json({ error: "Unauthorized" }); return;
    }
    res.setHeader(AGENT_AUTH_RESULT_HEADER, AGENT_AUTH_RESULT_ACCEPTED);
    await openEventStream({ res, token, agentVersion: req.header("X-Agent-Version"), installationId: req.header("X-Agent-Installation") });
  } catch (err) {
    if (isDatabaseBusyError(err) || databaseHealth.unavailable(err)) { next(err); return; }
    console.error("[Agent Events] Error:", err); res.status(500).json({ error: "Internal server error" });
  }
});

agentApiRouter.post("/api/agent/register", async (req, res, next) => {
  try {
    const { token, osInfo, cpuInfo, memoryTotal, agentVersion } = req.body;
    if (!token) { res.status(400).json({ error: "Token is required" }); return; }
    if (token !== getResolvedAgentToken(req)) { res.status(403).json({ error: "Registration token does not match authenticated token" }); return; }
    const rawIid = (req as any).agentInstallationId ?? req.body.installationId, iid = normalizeAgentInstallationId(rawIid);
    if (rawIid && !iid) { res.status(400).json({ error: "Invalid Agent installation identity" }); return; }
    const host = await db.getHostByAgentToken(token);
    if (!host) {
      const tomb = resolveAgentUninstallTombstoneByToken(token);
      if (tomb) { res.json({ success: true, hostId: tomb.hostId, message: "Host registered" }); return; }
      res.status(401).json({ error: "Invalid token" }); return;
    }
    clearAgentUninstallTombstone(token);
    const claim = await claimAgentInstallation(host.id, iid);
    if (!claim.accepted) { res.json(agentSupersededResponse); return; }
    if (claim.changed) supersedeAgentEventClient(host.id);
    if (req.body?.occupiedPorts !== undefined) updateHostOccupiedPorts(host.id, req.body.occupiedPorts);
    const addr = mergeAgentReportedAddress(req.body, host);
    const entryChanged = (["ip", "ipv4", "ipv6"] as const).some((k) => String(addr[k] || "") !== String((host as any)[k] || ""));
    const reportedVer = normalizeAgentText(agentVersion, 64) || (host as any).agentVersion;
    const defT = isReleaseSemver(AGENT_VERSION) ? AGENT_VERSION : "", reqT = (host as any).agentUpgradeTargetVersion || defT;
    const upgradeSatisfied = Boolean((host as any).agentUpgradeRequested && reportedVer && reqT && isAgentUpgradeTargetSatisfied(reportedVer, reqT, defT || undefined));
    await db.updateHost(host.id, {
      ...addr, ...(entryChanged ? { geoCountryCode: null, geoCountryName: null, geoRegion: null, geoEmoji: null, geoLatitudeMicro: null, geoLongitudeMicro: null, geoUpdatedAt: null } : {}),
      osInfo: normalizeAgentText(osInfo, 256) || host.osInfo, cpuInfo: normalizeAgentText(cpuInfo, 256) || host.cpuInfo,
      memoryTotal: memoryTotal || host.memoryTotal, agentVersion: reportedVer,
      ...(upgradeSatisfied ? { agentUpgradeRequested: false, agentUpgradeTargetVersion: null, agentUpgradeReleaseVersion: null } : {}),
      isOnline: true, lastHeartbeat: new Date(),
    });
    if (entryChanged) await handleHostAddressChanged(host.id, { ...host, ...addr }, host, "agent-address-changed");
    await resetAgentRuntimeStateForRecovery(host.id, claim.changed ? "agent-installation-replaced" : "agent-registered", true);
    invalidateAgentDesiredStateCache(host.id);
    res.json({ success: true, hostId: host.id, message: "Host registered" });
  } catch (err) {
    if (isDatabaseBusyError(err) || databaseHealth.unavailable(err)) { next(err); return; }
    console.error("[Agent Register] Error:", err); res.status(500).json({ error: "Internal server error" });
  }
});

registerAgentHeartbeatRoute(agentApiRouter);
registerAgentStatusRoutes(agentApiRouter);
registerAgentSelfTestRoutes(agentApiRouter);
registerAgentReportRoutes(agentApiRouter);
agentRouter.use(agentApiRouter);

agentRouter.get("/api/agent/install.sh", async (req, res) => {
  try {
    if (String(process.env.JUSTFORWARD_ALLOW_PANEL_AGENT_INSTALL || "").trim().toLowerCase() !== "true") {
      res.status(403).setHeader("Content-Type", "text/plain; charset=utf-8").setHeader("Cache-Control", "no-store").send("Agent installation from panel is disabled by default.\n"); return;
    }
    const auth = String(req.header("authorization") || "").trim();
    const token = auth.match(/^Bearer\s+(.+)$/i)?.[1]?.trim() || (typeof req.query.token === "string" ? req.query.token.trim() : "");
    const host = token && token.length <= 256 ? await db.getHostByAgentToken(token) : null;
    if (!host) { res.status(401).setHeader("Content-Type", "text/plain; charset=utf-8").send("Unauthorized\n"); return; }
    const accelerator = await readGithubAccelerator().catch(() => null);
    res.setHeader("Content-Type", "text/plain; charset=utf-8").setHeader("Cache-Control", "no-store").send(generateInstallScript(await resolvePanelUrl(req), { defaultToken: token, githubAccelerator: accelerator }));
  } catch (err) {
    console.warn(`[Agent] install script unavailable: ${errMsg(err)}`);
    if (res.headersSent) { res.end(); return; }
    res.status(503).setHeader("Content-Type", "text/plain; charset=utf-8").setHeader("Retry-After", "10").send("echo 'JustForward panel is temporarily unavailable. Please retry in a moment.' >&2\nexit 1\n");
  }
});

export { agentRouter };
