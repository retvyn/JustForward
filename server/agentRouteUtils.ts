import crypto from "crypto";
import { isSelfTestMeta, type SelfTestMeta } from "../shared/agentDtos";
import { isUdpOnlyProtocol, linkProbeMethodForRule, normalizeLinkProbeMethod } from "../shared/latencyProbe";

export const AGENT_PLUGIN_TASK_VERSION = "0.0.0", AGENT_PANEL_MIGRATION_VERSION = "0.0.0", JUSTFORWARD_BASE_AGENT_VERSION = "0.0.0";
export const normalizeVersion = (v: string | null | undefined) => String(v || "").trim().replace(/^v/i, "");

export function compareVersions(a: string | null | undefined, b: string | null | undefined) {
  const split = (raw: string | null | undefined) => { const n = normalizeVersion(raw), d = n.indexOf("-"); return { core: (d >= 0 ? n.slice(0, d) : n).split(".").map((x) => Number.parseInt(x, 10) || 0), pre: d >= 0 ? n.slice(d + 1) : "" }; };
  const va = split(a), vb = split(b);
  for (let i = 0; i < Math.max(va.core.length, vb.core.length); i++) { const diff = (va.core[i] || 0) - (vb.core[i] || 0); if (diff !== 0) return diff > 0 ? 1 : -1; }
  return !va.pre && !vb.pre ? 0 : !va.pre ? 1 : !vb.pre ? -1 : va.pre.localeCompare(vb.pre, undefined, { numeric: true });
}

export const isAgentVersionAtLeast = (v: string | null | undefined, t: string | null | undefined) => Boolean(v && t && compareVersions(v, t) >= 0);
export function supportsAgentFeature(version: string | null | undefined, legacyMin: string, jfMin = JUSTFORWARD_BASE_AGENT_VERSION) {
  const n = normalizeVersion(version);
  if (!n) return false;
  if (n.toLowerCase() === "dev") return true;
  const major = Number.parseInt(n.split(".")[0] || "", 10);
  return Number.isFinite(major) && compareVersions(n, major === 2 ? legacyMin : jfMin) >= 0;
}
export function isAgentUpgradeTargetSatisfied(v: string | null | undefined, t: string | null | undefined, cur?: string | null) {
  const nv = normalizeVersion(v), nt = normalizeVersion(t);
  return !nv || !nt ? false : cur && compareVersions(nt, cur) < 0 ? nv === nt : compareVersions(nv, nt) >= 0;
}
export const isAgentVersionBehind = (v: string | null | undefined, t: string | null | undefined) => Boolean(v && t && compareVersions(v, t) < 0);
export const hasAgentVersionChanged = (prev: string | null | undefined, rep: string | null | undefined) => { const r = normalizeVersion(rep); return Boolean(r && r !== normalizeVersion(prev)); };
export const tunnelSecretSeed = (t: any) => (t?.secret ? String(t.secret) : crypto.createHash("sha256").update(`justforward-tunnel:${t?.id}:${t?.entryHostId}:${t?.exitHostId}`).digest("hex"));

export function parseSelfTestMeta(msg: unknown): SelfTestMeta | null {
  if (typeof msg !== "string" || !msg.trim().startsWith("{")) return null;
  try { const p = JSON.parse(msg); return isSelfTestMeta(p) ? p : null; } catch { return null; }
}

const intVal = (v: unknown, fb = 0) => (Number.isSafeInteger(Number(v)) ? Number(v) : fb);

export function buildTunnelAgentSelfTestPayload(test: { id?: unknown }, meta: SelfTestMeta | null) {
  if (meta?.kind !== "tunnel" && meta?.kind !== "tunnel-hop") return null;
  const method = normalizeLinkProbeMethod(meta.method || "ping_tcp");
  return { testId: intVal(test?.id), kind: meta.kind, tunnelId: intVal(meta.tunnelId), ruleId: 0, forwardType: "gost-tunnel", protocol: method, method, sourcePort: 0, targetIp: meta.targetIp, targetPort: intVal(meta.targetPort), wireGuardPeerId: meta.wireGuardPeerId };
}

export function buildForwardChainAgentSelfTestPayload(test: { id?: unknown; ruleId?: unknown }, meta: SelfTestMeta | null) {
  if (meta?.kind !== "forward-chain") return null;
  const method = normalizeLinkProbeMethod(meta.method);
  return { testId: intVal(test?.id), kind: meta.runtimeDependent === false ? "forward-chain-target" : "forward-chain", groupId: intVal(meta.groupId), ruleId: intVal(test?.ruleId), forwardType: "forward-chain", protocol: method, method, sourcePort: intVal(meta.entrySourcePort), targetIp: meta.targetIp || meta.entryIp, targetPort: intVal(meta.targetPort || meta.entrySourcePort) };
}

export function buildMetaAgentSelfTestPayload(test: { id?: unknown; ruleId?: unknown }, meta: SelfTestMeta | null) {
  const tp = buildTunnelAgentSelfTestPayload(test, meta);
  if (tp) return tp;
  if (meta?.kind === "forward-group") {
    const method = normalizeLinkProbeMethod(meta.method);
    return { testId: intVal(test.id), ruleId: intVal(meta.runtimeRuleId), forwardType: meta.forwardType, protocol: method, method, sourcePort: intVal(meta.sourcePort), targetIp: meta.targetIp, targetPort: intVal(meta.targetPort) };
  }
  if (meta?.kind === "forward-via-tunnel" || meta?.kind === "forward-via-tunnel-entry") {
    const entry = meta.kind === "forward-via-tunnel-entry", method = normalizeLinkProbeMethod(meta.method);
    return { testId: intVal(test?.id), kind: meta.kind, tunnelId: intVal(meta.tunnelId), ruleId: intVal(test?.ruleId), forwardType: "gost-tunnel", protocol: method, method, sourcePort: entry ? intVal(meta.entrySourcePort) : 0, targetIp: entry ? meta.entryIp : meta.targetIp, targetPort: intVal(entry ? meta.entrySourcePort : meta.targetPort) };
  }
  return buildForwardChainAgentSelfTestPayload(test, meta);
}

export function buildRuleAgentSelfTestPayload(test: { id?: unknown; ruleId?: unknown }, rule: any, targetIp = rule?.targetIp) {
  const method = linkProbeMethodForRule(rule);
  return { testId: intVal(test?.id), ruleId: intVal(rule?.id ?? test?.ruleId), forwardType: String(rule?.forwardType || ""), protocol: isUdpOnlyProtocol(rule?.protocol) ? "udp" : method, method, sourcePort: intVal(rule?.sourcePort), targetIp: String(targetIp || ""), targetPort: intVal(rule?.targetPort) };
}

export async function claimPendingSelfTestsForAgent(input: { pendingTests: any[]; markRunning: (id: number) => Promise<boolean>; resolveRule: (id: number) => Promise<any>; resolveTargetIp?: (rule: any) => Promise<unknown> }) {
  const out: any[] = [];
  for (const test of input.pendingTests || []) {
    const testId = Number(test?.id);
    if (!Number.isInteger(testId) || testId <= 0) continue;
    let payload: any = buildMetaAgentSelfTestPayload(test, parseSelfTestMeta(test?.requestMessage ?? test?.message));
    if (!payload) {
      const rid = Number(test?.ruleId), rule = Number.isInteger(rid) && rid > 0 ? await input.resolveRule(rid) : null;
      if (!rule) continue;
      payload = buildRuleAgentSelfTestPayload(test, rule, input.resolveTargetIp ? await input.resolveTargetIp(rule) : rule.targetIp);
    }
    if (payload && await input.markRunning(testId)) out.push(payload);
  }
  return out;
}
