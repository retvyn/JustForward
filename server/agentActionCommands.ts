import { normalizeForwardRuleProtocol, normalizeJustForwardTcpMode, type JustForwardTcpMode } from "@shared/forwardTypes";

export type PortForwardTool = "iptables" | "nftables" | "realm" | "socat" | "gost" | "justforward";
export type CountingRuleMode = "none" | "kernel" | "process";
export type PortForwardSpec = {
  ruleId: number; tool: PortForwardTool; protocol: "tcp" | "udp" | "both"; listenPort: number; targetHost: string; targetPort: number;
  justforwardTcpMode?: JustForwardTcpMode;
  extraRemotes?: string[]; balance?: string; bindIp?: string; interfaceName?: string;
  proxyProtocolReceive?: boolean; proxyProtocolSend?: boolean; proxyProtocolVersion?: 1 | 2;
  rateLimitMbps?: number; tcpFastOpen?: boolean; zeroCopy?: boolean; listenTransport?: string; remoteTransport?: string;
};

export const GOST_API_DIR = "/run/justforward-agent/gost-api";
export const countingRuleModeForForwardType = (t?: string): CountingRuleMode => { const n = String(t || "").trim().toLowerCase(); return n === "nftables" || n === "justforward" ? "none" : n === "iptables" ? "kernel" : "process"; };
export const gostRuntimeApiConfig = (service: string) => ({ addr: `unix://${GOST_API_DIR}/${service}.sock` });

const cleanTarget = (v: unknown) => { const a = String(v || "").trim().replace(/^\[(.*)\]$/, "$1"); if (a && (a.length > 253 || !/^[A-Za-z0-9_:][A-Za-z0-9_.:-]*$/.test(a))) throw new Error("Invalid forwarding target address"); return a; };
const cleanIface = (v: unknown) => { const s = String(v || "").trim(); return s && s.length <= 15 && /^[a-zA-Z0-9_.:-]+$/.test(s) ? s : ""; };
const cleanTool = (v: unknown): PortForwardTool => { const t = String(v || "").trim().toLowerCase(); return t === "iptables" || t === "nftables" || t === "realm" || t === "socat" || t === "gost" || t === "justforward" ? t : "gost"; };
const cleanStr = (v: unknown, max: number, re: RegExp, err: string) => { const s = String(v || "").trim(); if (s && (s.length > max || !re.test(s))) throw new Error(err); return s; };

export function buildPortForwardSpec(input: {
  ruleId: number; tool: unknown; protocol?: unknown; listenPort: number; targetHost: unknown; targetPort: number;
  justforwardTcpMode?: unknown;
  extraRemotes?: string[]; balance?: unknown; bindIp?: unknown; interfaceName?: unknown;
  proxyProtocolReceive?: boolean; proxyProtocolSend?: boolean; proxyProtocolVersion?: number;
  rateLimitMbps?: number; tcpFastOpen?: boolean; zeroCopy?: boolean; listenTransport?: unknown; remoteTransport?: unknown;
}): PortForwardSpec {
  const tool = cleanTool(input.tool);
  const extraRemotes = Array.isArray(input.extraRemotes) ? input.extraRemotes.map((x) => cleanStr(x, 265, /^[A-Za-z0-9_.:[\]-]+$/, "Invalid extra remote endpoint")).filter(Boolean) : [];
  const balance = extraRemotes.length > 0 ? cleanStr(input.balance, 256, /^[A-Za-z0-9_:,.\s-]+$/, "Invalid realm balance specification") : "";
  const listenTransport = cleanStr(input.listenTransport, 256, /^[A-Za-z0-9._:/;=-]+$/, "Invalid realm transport specification");
  const remoteTransport = cleanStr(input.remoteTransport, 256, /^[A-Za-z0-9._:/;=-]+$/, "Invalid realm transport specification");
  return {
    ruleId: Math.max(0, Math.floor(Number(input.ruleId) || 0)), tool, protocol: normalizeForwardRuleProtocol(input.protocol, "both"),
    ...(tool === "justforward" ? { justforwardTcpMode: normalizeJustForwardTcpMode(input.justforwardTcpMode) } : {}),
    listenPort: Math.max(0, Math.min(65535, Math.floor(Number(input.listenPort) || 0))), targetHost: cleanTarget(input.targetHost),
    targetPort: Math.max(0, Math.min(65535, Math.floor(Number(input.targetPort) || 0))),
    ...(extraRemotes.length > 0 ? { extraRemotes } : {}), ...(balance ? { balance } : {}),
    bindIp: cleanTarget(input.bindIp || ""), interfaceName: cleanIface(input.interfaceName),
    proxyProtocolReceive: !!input.proxyProtocolReceive, proxyProtocolSend: !!input.proxyProtocolSend,
    proxyProtocolVersion: Number(input.proxyProtocolVersion) === 2 ? 2 : 1, rateLimitMbps: Math.max(0, Math.round(Number(input.rateLimitMbps) || 0)),
    tcpFastOpen: !!input.tcpFastOpen, zeroCopy: !!input.zeroCopy,
    ...(listenTransport ? { listenTransport } : {}), ...(remoteTransport ? { remoteTransport } : {}),
  };
}

const FORBIDDEN_KEYS = ["preCommands", "commands", "postCommands", "removalCommands", "removalToken", "rollbackCommands", "svcName", "svcNameExtra", "unit", "unitExtra", "validateCommand", "pluginId", "fxp", "wireGuard", "requiresMimicEnvironment"] as const;

export function sanitizeStructuredAgentAction<T extends Record<string, any>>(action: T): T {
  const cleaned: Record<string, any> = { ...action };
  for (const k of FORBIDDEN_KEYS) delete cleaned[k];
  if (Array.isArray(cleaned.managedConfigs)) {
    cleaned.managedConfigs = cleaned.managedConfigs
      .filter((c: any) => c && typeof c.path === "string" && (c.path.startsWith("/etc/justforward/runtime/") || c.path.startsWith("/etc/justforward/realm/")))
      .map(({ validateCommand: _drop, ...safe }: any) => ({ ...safe, mode: 0o600 }));
  }
  return cleaned as T;
}
