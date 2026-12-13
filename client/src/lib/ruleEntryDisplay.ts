export type EntryAddressFamily = "ipv4" | "ipv6" | "hostname" | "unknown";
export type RuleEntryAddress = { label: string; value: string };

export function resolveRuleEntryHost<T extends { id?: unknown }>(
  hosts: ReadonlyMap<number, T> | readonly T[] | null | undefined,
  hostId: unknown,
  nestedHost?: T | null,
): T | null {
  const id = Number(hostId || 0);
  if (id > 0 && hosts) {
    const found = hosts instanceof Map ? hosts.get(id) : (hosts as readonly T[]).find((h) => Number(h?.id || 0) === id);
    if (found) return found;
  }
  return nestedHost || null;
}

function cleanAddressLiteral(value: unknown) {
  let text = String(value || "").trim().replace(/^tcp:\/\//i, "").trim();
  if (text.startsWith("[") && text.includes("]")) return text.slice(1, text.indexOf("]")).trim();
  return text;
}

export function getEntryAddressFamily(value: unknown): EntryAddressFamily {
  const text = cleanAddressLiteral(value);
  if (!text) return "unknown";
  const parts = text.split(".");
  if (parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) return "ipv4";
  const withoutZone = text.replace(/%.+$/, "");
  if (withoutZone.includes(":") && /^[0-9a-f:.]+$/i.test(withoutZone)) return "ipv6";
  return /^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$/i.test(text) ? "hostname" : "unknown";
}

export function appendRuleEntryIpv6Addresses<T extends RuleEntryAddress>(entries: readonly T[], candidates: readonly T[]): T[] {
  const rows = entries.slice();
  const seen = new Set(rows.map((e) => e.value.trim()));
  for (const e of candidates) {
    const value = e.value.trim();
    if (getEntryAddressFamily(value) !== "ipv6" || seen.has(value)) continue;
    seen.add(value);
    rows.push({ ...e, value });
  }
  return rows;
}

export function filterRuleEntryAddressesForDisplay<T extends RuleEntryAddress>(entries: readonly T[], includeIpv6 = false): T[] {
  if (includeIpv6) return entries.slice();
  const hasPrimary = entries.some((e) => { const f = getEntryAddressFamily(e.value); return f === "ipv4" || f === "hostname"; });
  return hasPrimary ? entries.filter((e) => getEntryAddressFamily(e.value) !== "ipv6") : entries.slice();
}
