import { FORWARD_PROTOCOL_LABELS, FORWARD_TYPES, isJustForwardTunnelProtocol, TUNNEL_PROTOCOLS, type ForwardProtocolKey, type ForwardProtocolSettings, normalizeForwardProtocolSettings } from "../shared/forwardTypes";
import { getSetting } from "./repositories/settingsRepository";
import { getTunnelById } from "./repositories/tunnelRepository";

export const UNSUPPORTED_FORWARD_PROTOCOL_MESSAGE = "当前不支持，请联系管理员";

function parseSettings(v: string | null | undefined) {
  if (!v) return null;
  try { return JSON.parse(v) as Record<string, unknown>; } catch { return null; }
}

export const getForwardProtocolSettings = async (): Promise<ForwardProtocolSettings> => normalizeForwardProtocolSettings(parseSettings(await getSetting("forwardProtocols")));

export function getTunnelProtocolKey(tunnel: any): ForwardProtocolKey | null {
  const mode = String(tunnel?.mode || "").toLowerCase();
  if (isJustForwardTunnelProtocol(mode)) return "jf_tc_l4";
  return (TUNNEL_PROTOCOLS as readonly string[]).includes(mode) ? mode as ForwardProtocolKey : null;
}

export function getRuleProtocolKey(rule: any, tunnel?: any | null): ForwardProtocolKey | null {
  if ((rule?.forwardType === "gost" || rule?.forwardType === "realm" || rule?.forwardType === "justforward") && rule?.tunnelId && tunnel) return getTunnelProtocolKey(tunnel);
  const ft = String(rule?.forwardType || "").toLowerCase();
  return (FORWARD_TYPES as readonly string[]).includes(ft) ? ft as ForwardProtocolKey : null;
}

export const isForwardProtocolKeyEnabled = (settings: ForwardProtocolSettings, key: ForwardProtocolKey | null) => !key || settings[key] !== false;
export const isTunnelProtocolEnabled = (settings: ForwardProtocolSettings, tunnel: any) => { const k = getTunnelProtocolKey(tunnel); return k !== null && isForwardProtocolKeyEnabled(settings, k); };
export const disabledProtocolError = (key: ForwardProtocolKey | null) => `${key ? FORWARD_PROTOCOL_LABELS[key] : "该协议"} ${UNSUPPORTED_FORWARD_PROTOCOL_MESSAGE}`;

export async function requireTunnelProtocolEnabled(tunnel: any) {
  const settings = await getForwardProtocolSettings(), key = getTunnelProtocolKey(tunnel);
  if (!key || !isForwardProtocolKeyEnabled(settings, key)) throw new Error(disabledProtocolError(key));
}

export async function requireRuleProtocolEnabled(rule: any, tunnel?: any | null) {
  const settings = await getForwardProtocolSettings();
  const key = getRuleProtocolKey(rule, tunnel ?? (rule?.tunnelId ? await getTunnelById(Number(rule.tunnelId)) : null));
  if (!isForwardProtocolKeyEnabled(settings, key)) throw new Error(disabledProtocolError(key));
}
