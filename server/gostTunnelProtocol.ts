import crypto from "crypto";
import { normalizeForwardRuleProtocol } from "@shared/forwardTypes";

export const GOST_MUX_KEEPALIVE_METADATA = {
  "mux.version": 2,
  "mux.keepaliveInterval": "15s",
  "mux.keepaliveTimeout": "45s",
  "mux.maxReceiveBuffer": 16_777_216,
  "mux.maxStreamBuffer": 1_048_576,
} as const;

export function isGostMuxTransport(mode: unknown): boolean {
  const m = String(mode || "").trim().toLowerCase();
  return m === "mtls" || m === "mwss" || m === "mtcp" || m === "mws";
}
export const gostMuxKeepaliveMetadata = (mode: unknown): Record<string, string | number> | undefined => isGostMuxTransport(mode) ? { ...GOST_MUX_KEEPALIVE_METADATA } : undefined;
export const gostTunnelHandlerMetadata = (base?: Record<string, unknown>): Record<string, unknown> => ({ ...(base || {}), "chain.strict": true });

type GostAuth = { username: string; password: string };
type GostComponent = { type: "forward" | "relay"; auth?: GostAuth; metadata?: Record<string, unknown> };
export type GostTunnelRuleProtocolPlan = { protocol: "tcp" | "udp" | "both"; entryNeedsTarget: boolean; chainConnector: GostComponent; exitHandler: GostComponent; exitTargetDialType: "tcp" | "udp" | null };

export function planGostTunnelExitRelay(input: { tunnelId: number; secretSeed: string; mode?: unknown }): GostComponent {
  const tunnelId = Math.max(0, Math.trunc(Number(input.tunnelId) || 0));
  return {
    type: "relay",
    auth: { username: `jf-exit-${tunnelId}`, password: crypto.createHash("sha256").update(`justforward-gost-exit-relay:v1|${String(input.secretSeed || "")}|${tunnelId}`).digest("hex") },
    metadata: { nodelay: true, ...(gostMuxKeepaliveMetadata(input.mode) || {}) },
  };
}

export function planGostTunnelRuleProtocol(input: { protocol: unknown; tunnelId: number; ruleId: number; secretSeed: string; mode?: unknown }): GostTunnelRuleProtocolPlan {
  const component = planGostTunnelExitRelay({ tunnelId: Math.max(0, Math.trunc(Number(input.tunnelId) || 0)), secretSeed: input.secretSeed, mode: input.mode });
  return { protocol: normalizeForwardRuleProtocol(input.protocol, "tcp"), entryNeedsTarget: true, chainConnector: component, exitHandler: component, exitTargetDialType: null };
}
