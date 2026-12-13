export const AGENT_REVERSE_GOST_VERSION = "0.0.0";

export function isReverseTunnel(tunnel: { connectionDirection?: unknown } | null | undefined) {
  return tunnel?.connectionDirection === "reverse";
}
