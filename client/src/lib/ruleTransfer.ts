import { t as translateText } from "@/i18n";
import { FORWARD_TYPES, JUSTFORWARD_TCP_MODES, type ForwardRuleProtocol, type ForwardType, type JustForwardTcpMode } from "@shared/forwardTypes";
import { z } from "zod";

export const RULE_TRANSFER_FILE_KIND = "justforward.forward-rules";
export const RULE_TRANSFER_FILE_VERSION = 1;
export const RULE_TRANSFER_MAX_IMPORT_COUNT = 500;
export const RULE_TRANSFER_MAX_FILE_SIZE = 5 * 1024 * 1024;
export const RULE_IMPORT_PORT_TEXT_MAX_LENGTH = 8192;
export const FLUX_RULE_MAX_TARGETS = 21;

export type ProxyProtocolVersion = 1 | 2;
export type FailoverStrategy = "fallback" | "round_robin" | "random" | "ip_hash";
export type RuleTransferFileRule = {
  name: string; forwardType: ForwardType; justforwardTcpMode?: JustForwardTcpMode; protocol: ForwardRuleProtocol; sourcePort: number; targetIp: string; targetPort: number; isEnabled: boolean;
  rateLimitMbps?: number; telegramErrorNotifyEnabled?: boolean; proxyProtocolReceive: boolean; proxyProtocolSend: boolean; proxyProtocolExitReceive: boolean; proxyProtocolExitSend: boolean;
  proxyProtocolVersion: ProxyProtocolVersion; tcpFastOpen: boolean; zeroCopy: boolean; udpOverTcp: boolean; udpOverTcpPort: number;
  failoverEnabled: boolean; failoverStrategy: FailoverStrategy; failoverTargets: Array<{ targetIp: string; targetPort: number }>; failoverSeconds: number; recoverSeconds: number; autoFailback: boolean;
};
export type RuleTransferFile = { kind: typeof RULE_TRANSFER_FILE_KIND; version: typeof RULE_TRANSFER_FILE_VERSION; exportedAt?: string; scope?: { type?: string; id?: number; name?: string }; rules: RuleTransferFileRule[] };
export type RuleTransferParseResult = { ok: true; file: RuleTransferFile } | { ok: false; error: string };
export type FluxRuleTarget = { targetIp: string; targetPort: number };
export type FluxRuleExportInput = { name: string; sourcePort: number; targetIp: string; targetPort: number; failoverEnabled?: boolean | number | null; failoverTargets?: readonly FluxRuleTarget[] | string | null };
export type FluxRuleTransferRule = { name: string; sourcePort: number; targetIp: string; targetPort: number; failoverEnabled: boolean; failoverTargets: FluxRuleTarget[] };
export type FluxRuleTransferEntry = FluxRuleTransferRule & { lineNumber: number; rawLine: string };
export type FluxRuleLineParseResult = { ok: true; rule: FluxRuleTransferRule } | { ok: false; error: string };
export type FluxRuleTransferLineResult = { ok: true; lineNumber: number; rawLine: string; rule: FluxRuleTransferRule } | { ok: false; lineNumber: number; rawLine: string; error: string };
export type FluxRuleTransferParseResult = { ok: true; items: FluxRuleTransferLineResult[]; validEntries: FluxRuleTransferEntry[]; invalidEntries: Array<{ lineNumber: number; rawLine: string; error: string }> } | { ok: false; error: string };

const isValidPort = (p: number) => Number.isInteger(p) && p >= 1 && p <= 65535;
const formatHostPort = (host: string, port: number) => { const t = String(host || "").trim(); return `${t.includes(":") && !t.startsWith("[") ? `[${t}]` : t}:${port}`; };
const isValidBracketedIpv6 = (host: string) => { try { new URL(`http://[${host}]/`); return true; } catch { return false; } };
const targetHostSchema = z.string().trim().min(1).max(253).refine((v) => /^[a-zA-Z0-9]([a-zA-Z0-9\-_.]*[a-zA-Z0-9])?$|^[a-fA-F0-9:.]+$/.test(v), "地址格式不正确");
const portSchema = z.number().int().min(1).max(65535);
const optBool = (def = false) => z.boolean().optional().default(def);

const ruleTransferRuleSchema = z.object({
  name: z.string().trim().min(1).max(128).optional().default("导入规则"),
  forwardType: z.enum(FORWARD_TYPES).optional().default("iptables"),
  justforwardTcpMode: z.enum(JUSTFORWARD_TCP_MODES).optional().default("sockmap"),
  protocol: z.enum(["tcp", "udp", "both"]).optional().default("both"),
  sourcePort: z.number().int().min(0).max(65535), targetIp: targetHostSchema, targetPort: portSchema,
  isEnabled: optBool(true), telegramErrorNotifyEnabled: optBool(),
  proxyProtocolReceive: optBool(), proxyProtocolSend: optBool(), proxyProtocolExitReceive: optBool(), proxyProtocolExitSend: optBool(),
  proxyProtocolVersion: z.union([z.literal(1), z.literal(2)]).optional().default(1),
  tcpFastOpen: optBool(), zeroCopy: optBool(), udpOverTcp: optBool(), udpOverTcpPort: z.number().int().min(0).max(65535).optional().default(0),
  failoverEnabled: optBool(), failoverStrategy: z.enum(["fallback", "round_robin", "random", "ip_hash"]).optional().default("fallback"),
  failoverTargets: z.array(z.object({ targetIp: targetHostSchema, targetPort: portSchema })).max(10).optional().default([]),
  failoverSeconds: z.number().int().min(10).max(3600).optional().default(60),
  recoverSeconds: z.number().int().min(10).max(3600).optional().default(120),
  autoFailback: optBool(true),
});

export function parseRuleImportPorts(text: string): { ok: true; ports: number[] } | { ok: false; error: string } {
  if (!text.trim()) return { ok: true, ports: [] };
  if (text.length > RULE_IMPORT_PORT_TEXT_MAX_LENGTH) return { ok: false, error: translateText("监听端口配置过长") };
  const ports: number[] = [], seen = new Set<number>();
  for (const part of text.split(/[,，]/)) {
    const m = part.trim().match(/^(\d{1,5})(?:\s*-\s*(\d{1,5}))?$/);
    if (!m) return { ok: false, error: translateText("监听端口格式错误，请使用 10000-10020,10025") };
    const start = Number(m[1]), end = Number(m[2] ?? m[1]);
    if (start < 1 || end > 65535 || start > end) return { ok: false, error: translateText("监听端口须在 1-65535 之间，范围起点不能大于终点") };
    for (let p = start; p <= end; p++) {
      if (seen.has(p)) return { ok: false, error: translateText("监听端口 {0} 重复，请检查范围是否重叠", [p]) };
      seen.add(p); ports.push(p);
    }
  }
  return { ok: true, ports };
}

export function assignRuleImportPorts<T extends { sourcePort: number }>(rules: readonly T[], ports: readonly number[], onlyUnassigned = false): T[] {
  let i = 0;
  return rules.map((r) => (onlyUnassigned && r.sourcePort > 0) || !ports.length ? { ...r } : { ...r, sourcePort: ports[i++] ?? 0 });
}

export function parseManualRuleImportLine(line: string): { sourcePort: number; targetIp: string; targetPort: number } | { error: string } {
  const m = line.trim().replace(/：/g, ":").match(/^(?:(\d+)\s*:\s*)?(\[[^\]]+\]|[^\s:\[\]]+)\s*:\s*(\d+)$/);
  if (!m) return { error: translateText("请按 目标地址:端口 或 监听端口:目标地址:端口 填写，IPv6 地址需加方括号") };
  const sourcePort = m[1] === undefined ? 0 : Number(m[1]), targetPort = Number(m[3]);
  if ((m[1] !== undefined && !isValidPort(sourcePort)) || !isValidPort(targetPort)) return { error: translateText("端口必须在 1-65535 之间") };
  const bracketed = m[2].startsWith("["), targetIp = bracketed ? m[2].slice(1, -1) : m[2];
  if (!targetHostSchema.safeParse(targetIp).success || (bracketed && !isValidBracketedIpv6(targetIp))) return { error: translateText("地址格式不正确") };
  return { sourcePort, targetIp, targetPort };
}

function normalizeFluxFailoverTargets(raw: FluxRuleExportInput["failoverTargets"]): FluxRuleTarget[] {
  let list: unknown = raw;
  if (typeof raw === "string") { try { list = JSON.parse(raw); } catch { return []; } }
  if (!Array.isArray(list)) return [];
  return list.map((x: any) => ({ targetIp: String(x?.targetIp || "").trim(), targetPort: Number(x?.targetPort || 0) })).filter((x) => x.targetIp.length > 0 && isValidPort(x.targetPort));
}

function parseFluxTargetToken(token: string): FluxRuleTarget | null {
  const m = token.trim().match(/^(?:\[([^\]]+)\]|([^\s:\[\]/?#]+)):(\d+)$/);
  if (!m) return null;
  const port = Number(m[3]);
  if (!isValidPort(port)) return null;
  if (m[1] !== undefined) {
    const host = m[1].trim();
    return host.includes(":") && targetHostSchema.safeParse(host).success && isValidBracketedIpv6(host) ? { targetIp: host, targetPort: port } : null;
  }
  const host = m[2].trim();
  if (!targetHostSchema.safeParse(host).success || (/^\d+\.\d+\.\d+\.\d+$/.test(host) && host.split(".").some((p) => Number(p) > 255))) return null;
  return { targetIp: host, targetPort: port };
}

export function serializeFluxRuleTransferText(rules: readonly FluxRuleExportInput[]): string {
  return rules.filter((r) => String(r?.targetIp || "").trim() && isValidPort(Number(r?.targetPort))).map((r) => {
    const targets: FluxRuleTarget[] = [{ targetIp: String(r.targetIp).trim(), targetPort: Number(r.targetPort) }];
    if (Boolean(r.failoverEnabled)) targets.push(...normalizeFluxFailoverTargets(r.failoverTargets));
    const remote = targets.map((x) => formatHostPort(x.targetIp, x.targetPort)).join(",");
    const name = String(r.name || "").replace(/[\r\n|]+/g, " ").trim() || formatHostPort(targets[0].targetIp, targets[0].targetPort);
    const sp = Number(r.sourcePort || 0);
    return isValidPort(sp) ? `${remote}|${name}|${sp}` : `${remote}|${name}`;
  }).join("\n");
}

export function parseFluxRuleTransferLine(line: string): FluxRuleLineParseResult {
  const trimmed = String(line || "").trim(), parts = trimmed ? trimmed.split("|") : [];
  if (parts.length < 2) return { ok: false, error: translateText("格式错误：需要至少包含目标地址和转发名称") };
  if (parts.length > 3) return { ok: false, error: translateText("格式错误：每行格式为 目标地址|转发名称|入口端口") };
  const [remoteAddrText, name, inPortText = ""] = parts.map((p) => p.trim());
  if (!remoteAddrText || !name) return { ok: false, error: translateText("目标地址和转发名称不能为空") };
  if (name.length > 128) return { ok: false, error: translateText("转发名称不能超过 128 个字符") };
  const rawTargets = remoteAddrText.split(",");
  if (rawTargets.length > FLUX_RULE_MAX_TARGETS) return { ok: false, error: translateText("目标地址最多支持 {0} 个", [FLUX_RULE_MAX_TARGETS]) };
  const targets: FluxRuleTarget[] = [];
  for (const tok of rawTargets) {
    const p = parseFluxTargetToken(tok);
    if (!p) return { ok: false, error: translateText("目标地址格式错误，应为 地址:端口 或 [IPv6]:端口，多个地址用逗号分隔") };
    targets.push(p);
  }
  let sourcePort = 0;
  if (inPortText) {
    const p = /^\d+$/.test(inPortText) ? Number(inPortText) : 0;
    if (!isValidPort(p)) return { ok: false, error: translateText("入口端口格式错误，应为 1-65535 之间的数字") };
    sourcePort = p;
  }
  const [primary, ...failoverTargets] = targets;
  return { ok: true, rule: { name, sourcePort, targetIp: primary.targetIp, targetPort: primary.targetPort, failoverEnabled: failoverTargets.length > 0, failoverTargets } };
}

export function parseFluxRuleTransferText(text: string): FluxRuleTransferParseResult {
  if (new TextEncoder().encode(text).byteLength > RULE_TRANSFER_MAX_FILE_SIZE) return { ok: false, error: translateText("规则文件不能超过 5 MiB") };
  const nonEmpty = text.replace(/^\uFEFF/, "").split(/\r?\n/).map((raw, i) => ({ lineNumber: i + 1, rawLine: raw.trim() })).filter((e) => e.rawLine.length > 0);
  if (!nonEmpty.length) return { ok: false, error: translateText("请输入要导入的规则数据") };
  if (nonEmpty.length > RULE_TRANSFER_MAX_IMPORT_COUNT) return { ok: false, error: translateText("单次最多导入 {0} 条规则", [RULE_TRANSFER_MAX_IMPORT_COUNT]) };
  const items: FluxRuleTransferLineResult[] = [], validEntries: FluxRuleTransferEntry[] = [], invalidEntries: Array<{ lineNumber: number; rawLine: string; error: string }> = [];
  for (const { lineNumber, rawLine } of nonEmpty) {
    const p = parseFluxRuleTransferLine(rawLine);
    if (p.ok) { items.push({ ok: true, lineNumber, rawLine, rule: p.rule }); validEntries.push({ lineNumber, rawLine, ...p.rule }); }
    else { items.push({ ok: false, lineNumber, rawLine, error: p.error }); invalidEntries.push({ lineNumber, rawLine, error: p.error }); }
  }
  return { ok: true, items, validEntries, invalidEntries };
}

export const serializeRuleTransferText = (rules: readonly Pick<RuleTransferFileRule, "sourcePort" | "targetIp" | "targetPort">[]) =>
  rules.map((r) => `${r.sourcePort > 0 ? `${r.sourcePort}:` : ""}${formatHostPort(r.targetIp, r.targetPort)}`).join("\n");

export function parseRuleTransferText(text: string): RuleTransferParseResult {
  if (new TextEncoder().encode(text).byteLength > RULE_TRANSFER_MAX_FILE_SIZE) return { ok: false, error: translateText("规则文件不能超过 5 MiB") };
  const lines = text.replace(/^\uFEFF/, "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (!lines.length) return { ok: false, error: translateText("文件中没有可导入的规则") };
  if (lines.length > RULE_TRANSFER_MAX_IMPORT_COUNT) return { ok: false, error: translateText("单次最多导入 {0} 条规则", [RULE_TRANSFER_MAX_IMPORT_COUNT]) };
  const rules = [];
  for (let i = 0; i < lines.length; i++) {
    const p = parseManualRuleImportLine(lines[i]);
    if ("error" in p) return { ok: false, error: translateText("第 {0} 行：{1}", [i + 1, p.error]) };
    rules.push({ ...p, name: formatHostPort(p.targetIp, p.targetPort).slice(0, 128) });
  }
  return parseRuleTransferFile({ kind: RULE_TRANSFER_FILE_KIND, version: RULE_TRANSFER_FILE_VERSION, rules });
}

function issueMessage(issue: z.ZodIssue) {
  const msg = issue.message ? translateText(issue.message) : "", path = issue.path.join(".");
  return path ? (msg ? translateText("字段 {0}：{1}", [path, msg]) : translateText("字段 {0}格式不正确", [path])) : (msg ? translateText("内容：{0}", [msg]) : translateText("内容格式不正确"));
}

export function parseRuleTransferFile(raw: unknown): RuleTransferParseResult {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { ok: false, error: translateText("文件内容不是有效的规则对象") };
  const src = raw as Record<string, unknown>;
  if (src.kind !== RULE_TRANSFER_FILE_KIND) return { ok: false, error: translateText("文件不是 JustForward 转发规则导出文件") };
  if (src.version !== RULE_TRANSFER_FILE_VERSION) return { ok: false, error: translateText("不支持该规则文件版本（当前支持 v{0}）", [RULE_TRANSFER_FILE_VERSION]) };
  if (!Array.isArray(src.rules) || !src.rules.length) return { ok: false, error: translateText("文件中没有可导入的规则") };
  if (src.rules.length > RULE_TRANSFER_MAX_IMPORT_COUNT) return { ok: false, error: translateText("单次最多导入 {0} 条规则", [RULE_TRANSFER_MAX_IMPORT_COUNT]) };
  const rules: RuleTransferFileRule[] = [];
  for (let i = 0; i < src.rules.length; i++) {
    const p = ruleTransferRuleSchema.safeParse(src.rules[i]);
    if (!p.success) return { ok: false, error: translateText("第 {0} 条规则{1}", [i + 1, issueMessage(p.error.issues[0])]) };
    rules.push(p.data);
  }
  const sc = src.scope && typeof src.scope === "object" && !Array.isArray(src.scope) ? src.scope as Record<string, unknown> : null;
  return {
    ok: true,
    file: {
      kind: RULE_TRANSFER_FILE_KIND, version: RULE_TRANSFER_FILE_VERSION,
      exportedAt: typeof src.exportedAt === "string" ? src.exportedAt : undefined,
      scope: sc ? { type: typeof sc.type === "string" ? sc.type : undefined, id: typeof sc.id === "number" ? sc.id : undefined, name: typeof sc.name === "string" ? sc.name : undefined } : undefined,
      rules,
    },
  };
}

export function findRuleTransferPortConflict(rules: readonly RuleTransferFileRule[]) {
  const seen = new Map<number, number>();
  for (let i = 0; i < rules.length; i++) {
    const p = rules[i].sourcePort;
    if (!p) continue;
    const prev = seen.get(p);
    if (prev !== undefined) return { port: p, firstIndex: prev, secondIndex: i };
    seen.set(p, i);
  }
  return null;
}
