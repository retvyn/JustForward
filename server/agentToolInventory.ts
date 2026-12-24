import { FORWARD_TYPES, type ForwardType } from "../shared/forwardTypes";
import { pruneMapEntries, setBoundedMapValue } from "./boundedCache";
import { appendPanelLog } from "./_core/panelLogger";
import { registerDatabaseCloseHook } from "./dbRuntime";

const TTL_MS = 3 * 60_000;
const PRUNE_INTERVAL_MS = 60_000;
const inventories = new Map<number, { tools: Partial<Record<ForwardType, boolean>>; reasons: Partial<Record<ForwardType, string>>; checkedAt: number }>();
const loggedInventories = new Map<number, {signature:string;at:number}>();
let lastPrunedAt = 0;
registerDatabaseCloseHook(() => { inventories.clear(); loggedInventories.clear(); lastPrunedAt = 0; });

function sameTools(a: Partial<Record<ForwardType, boolean>>, b: Partial<Record<ForwardType, boolean>>) {
  for (let i = 0; i < FORWARD_TYPES.length; i += 1) {
    const type = FORWARD_TYPES[i];
    if (a[type] !== b[type]) return false;
  }
  return true;
}

function sameReasons(a: Partial<Record<ForwardType, string>>, b: Partial<Record<ForwardType, string>>) {
  for (let i = 0; i < FORWARD_TYPES.length; i += 1) {
    const type = FORWARD_TYPES[i];
    if ((a[type] || "") !== (b[type] || "")) return false;
  }
  return true;
}

export function updateAgentToolInventory(hostId: number, value: unknown, checkedAtValue: unknown, now = Date.now(), reasonsValue?: unknown) {
  if (!Number.isSafeInteger(hostId) || hostId <= 0 || !value || typeof value !== "object" || Array.isArray(value)) return;
  const checkedAt = Number(checkedAtValue);
  if (!Number.isSafeInteger(checkedAt) || checkedAt > now + 30_000 || checkedAt < now - TTL_MS) return;
  const existing = inventories.get(hostId);
  if (existing && existing.checkedAt > checkedAt) return;
  const tools: Partial<Record<ForwardType, boolean>> = {};
  const reasons: Partial<Record<ForwardType, string>> = {};
  let hasTool = false;
  const rawReasons = reasonsValue && typeof reasonsValue === "object" && !Array.isArray(reasonsValue) ? (reasonsValue as Record<string, unknown>) : null;
  for (const type of FORWARD_TYPES) {
    const available = (value as Record<string, unknown>)[type];
    if (typeof available === "boolean") { tools[type] = available; hasTool = true; }
    const reason = rawReasons?.[type];
    if (typeof reason === "string" && reason.trim()) reasons[type] = reason.trim().slice(0, 200);
  }
  if (!hasTool) return;
  if (existing && existing.checkedAt === checkedAt && sameTools(existing.tools, tools) && sameReasons(existing.reasons, reasons)) return;
  if (now - lastPrunedAt >= PRUNE_INTERVAL_MS) {
    pruneMapEntries(inventories, (inventory) => now - inventory.checkedAt > TTL_MS);
    lastPrunedAt = now;
  }
  setBoundedMapValue(inventories, hostId, { tools, reasons, checkedAt }, 5000);
  const signature = FORWARD_TYPES.map((type) => `${type}:${tools[type] ?? "unknown"}`).join(",");
  const logged = loggedInventories.get(hostId);
  if ((!logged || logged.signature !== signature) && (!logged || now - logged.at >= 60_000)) {
    setBoundedMapValue(loggedInventories,hostId,{signature,at:now},5000);
    appendPanelLog(logged ? "warn" : "info",`[AgentTools] host=${hostId} executable inventory ${logged ? "changed" : "received"} ${signature}; discovery only, not a runtime health check`);
  }
}

export function getAgentToolAvailability(hostId: number, type: ForwardType, now = Date.now()) {
  const inventory = inventories.get(hostId);
  if (!inventory || now - inventory.checkedAt > TTL_MS) {
    inventories.delete(hostId);
    return { status: "unknown" as const, checkedAt: null, reason: undefined as string | undefined };
  }
  const value = inventory.tools[type];
  if (value === true) return { status: "available" as const, checkedAt: inventory.checkedAt, reason: undefined as string | undefined };
  if (value === false) return { status: "missing" as const, checkedAt: inventory.checkedAt, reason: inventory.reasons[type] };
  if (type === "justforward") {
    return { status: "missing" as const, checkedAt: inventory.checkedAt, reason: inventory.reasons[type] || "请升级 Agent 后使用 JustForward 转发引擎" };
  }
  return { status: "unknown" as const, checkedAt: inventory.checkedAt, reason: inventory.reasons[type] };
}

export function getAgentToolInventory(hostId: number, now = Date.now()): Partial<Record<ForwardType, boolean>> | undefined {
  const inventory = inventories.get(hostId);
  if (!inventory || now - inventory.checkedAt > TTL_MS) {
    inventories.delete(hostId);
    return undefined;
  }
  return { ...inventory.tools };
}

export function getAgentToolReasons(hostId: number, now = Date.now()): Partial<Record<ForwardType, string>> | undefined {
  const inventory = inventories.get(hostId);
  if (!inventory || now - inventory.checkedAt > TTL_MS) {
    inventories.delete(hostId);
    return undefined;
  }
  return Object.keys(inventory.reasons).length > 0 ? { ...inventory.reasons } : undefined;
}
