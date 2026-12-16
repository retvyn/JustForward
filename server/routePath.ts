const AGENT_ROUTE_PREFIXES = ["/api/agent", "/api/sync", "/api/stream"] as const;

export function normalizeRoutePath(raw: unknown): string {
  const pathOnly = String(raw || "").split("?")[0].split("#")[0];
  return pathOnly.replace(/\/{2,}/g, "/").toLowerCase();
}

export function isAgentRoutePath(p: string): boolean {
  const norm = normalizeRoutePath(p);
  return AGENT_ROUTE_PREFIXES.some((pre) => norm === pre || norm.startsWith(`${pre}/`));
}
