import { t } from "@/i18n";

export const RULE_TRANSFER_MAX_IMPORT_COUNT = 500, RULE_TRANSFER_MAX_FILE_SIZE = 5 * 1024 * 1024;
type Target = { targetIp: string; targetPort: number };
type ExportInput = { name: string; sourcePort: number; targetIp: string; targetPort: number; failoverEnabled?: boolean | number | null; failoverTargets?: readonly Target[] | string | null };
type ParsedRule = { name: string; sourcePort: number; targetIp: string; targetPort: number; failoverEnabled: boolean; failoverTargets: Target[] };
export type FluxRuleTransferEntry = ParsedRule & { lineNumber: number; rawLine: string };
type LineRes = { ok: true; lineNumber: number; rawLine: string; rule: ParsedRule } | { ok: false; lineNumber: number; rawLine: string; error: string };

const HOST_RE = /^[a-zA-Z0-9]([a-zA-Z0-9\-_.]*[a-zA-Z0-9])?$|^[a-fA-F0-9:.]+$/, MAX_TARGETS = 21;
const isPort = (p: number) => Number.isInteger(p) && p >= 1 && p <= 65535;
const fmtHP = (h: string, p: number) => { const s = String(h || "").trim(); return `${s.includes(":") && !s.startsWith("[") ? `[${s}]` : s}:${p}`; };
const isHost = (v: string) => v.length >= 1 && v.length <= 253 && HOST_RE.test(v);
const normTargets = (raw: ExportInput["failoverTargets"]): Target[] => {
  let list: unknown = raw; if (typeof raw === "string") { try { list = JSON.parse(raw); } catch { return []; } }
  return Array.isArray(list) ? list.map((x: any) => ({ targetIp: String(x?.targetIp || "").trim(), targetPort: Number(x?.targetPort || 0) })).filter((x) => x.targetIp.length > 0 && isPort(x.targetPort)) : [];
};
function parseTarget(tok: string): Target | null {
  const m = tok.trim().match(/^(?:\[([^\]]+)\]|([^\s:\[\]/?#]+)):(\d+)$/); if (!m) return null;
  const port = Number(m[3]); if (!isPort(port)) return null;
  if (m[1] !== undefined) { const h = m[1].trim(); if (!h.includes(":") || !isHost(h)) return null; try { new URL(`http://[${h}]/`); return { targetIp: h, targetPort: port }; } catch { return null; } }
  const h = m[2].trim();
  return !isHost(h) || (/^\d+\.\d+\.\d+\.\d+$/.test(h) && h.split(".").some((p) => Number(p) > 255)) ? null : { targetIp: h, targetPort: port };
}

export function serializeFluxRuleTransferText(rules: readonly ExportInput[]): string {
  return rules.filter((r) => String(r?.targetIp || "").trim() && isPort(Number(r?.targetPort))).map((r) => {
    const targets: Target[] = [{ targetIp: String(r.targetIp).trim(), targetPort: Number(r.targetPort) }, ...(r.failoverEnabled ? normTargets(r.failoverTargets) : [])];
    const remote = targets.map((x) => fmtHP(x.targetIp, x.targetPort)).join(","), name = String(r.name || "").replace(/[\r\n|]+/g, " ").trim() || fmtHP(targets[0].targetIp, targets[0].targetPort), sp = Number(r.sourcePort || 0);
    return isPort(sp) ? `${remote}|${name}|${sp}` : `${remote}|${name}`;
  }).join("\n");
}
export function parseFluxRuleTransferLine(line: string): { ok: true; rule: ParsedRule } | { ok: false; error: string } {
  const trimmed = String(line || "").trim(), parts = trimmed ? trimmed.split("|") : [];
  if (parts.length < 2) return { ok: false, error: t("格式错误：需要至少包含目标地址和转发名称") };
  if (parts.length > 3) return { ok: false, error: t("格式错误：每行格式为 目标地址|转发名称|入口端口") };
  const [remote, name, inPort = ""] = parts.map((p) => p.trim());
  if (!remote || !name) return { ok: false, error: t("目标地址和转发名称不能为空") };
  if (name.length > 128) return { ok: false, error: t("转发名称不能超过 128 个字符") };
  const rawTargets = remote.split(",");
  if (rawTargets.length > MAX_TARGETS) return { ok: false, error: t("目标地址最多支持 {0} 个", [MAX_TARGETS]) };
  const targets: Target[] = [];
  for (const tok of rawTargets) { const p = parseTarget(tok); if (!p) return { ok: false, error: t("目标地址格式错误，应为 地址:端口 或 [IPv6]:端口，多个地址用逗号分隔") }; targets.push(p); }
  let sourcePort = 0;
  if (inPort) { const p = /^\d+$/.test(inPort) ? Number(inPort) : 0; if (!isPort(p)) return { ok: false, error: t("入口端口格式错误，应为 1-65535 之间的数字") }; sourcePort = p; }
  const [primary, ...failoverTargets] = targets;
  return { ok: true, rule: { name, sourcePort, targetIp: primary.targetIp, targetPort: primary.targetPort, failoverEnabled: failoverTargets.length > 0, failoverTargets } };
}
export function parseFluxRuleTransferText(text: string): { ok: true; items: LineRes[]; validEntries: FluxRuleTransferEntry[]; invalidEntries: Array<{ lineNumber: number; rawLine: string; error: string }> } | { ok: false; error: string } {
  if (new TextEncoder().encode(text).byteLength > RULE_TRANSFER_MAX_FILE_SIZE) return { ok: false, error: t("规则文件不能超过 5 MiB") };
  const nonEmpty = text.replace(/^\uFEFF/, "").split(/\r?\n/).map((raw, i) => ({ lineNumber: i + 1, rawLine: raw.trim() })).filter((e) => e.rawLine.length > 0);
  if (!nonEmpty.length) return { ok: false, error: t("请输入要导入的规则数据") };
  if (nonEmpty.length > RULE_TRANSFER_MAX_IMPORT_COUNT) return { ok: false, error: t("单次最多导入 {0} 条规则", [RULE_TRANSFER_MAX_IMPORT_COUNT]) };
  const items: LineRes[] = [], validEntries: FluxRuleTransferEntry[] = [], invalidEntries: Array<{ lineNumber: number; rawLine: string; error: string }> = [];
  for (const { lineNumber, rawLine } of nonEmpty) {
    const p = parseFluxRuleTransferLine(rawLine);
    if (p.ok) { items.push({ ok: true, lineNumber, rawLine, rule: p.rule }); validEntries.push({ lineNumber, rawLine, ...p.rule }); }
    else { items.push({ ok: false, lineNumber, rawLine, error: p.error }); invalidEntries.push({ lineNumber, rawLine, error: p.error }); }
  }
  return { ok: true, items, validEntries, invalidEntries };
}
