import { siteBrandingScope } from "./siteBranding";
import { resolveClientRoute } from "@shared/clientRoutes";

export type SidebarPresentationGroup = { label: string; items: { path: string; label: string }[] };
const PREFIX = "justforward.sidebar.presentation.v1:", MAX_AGE = 8 * 60 * 60_000;

function normalize(groups: unknown): SidebarPresentationGroup[] {
  if (!Array.isArray(groups) || groups.length > 8) return [];
  return groups.flatMap((g) => {
    if (!g || typeof g.label !== "string" || !Array.isArray(g.items) || g.items.length > 100) return [];
    const items = g.items.flatMap((i: any) => !i || typeof i.path !== "string" || typeof i.label !== "string" || i.path.length > 256 || !resolveClientRoute(i.path)?.dashboard || /[?#]/.test(i.path) ? [] : [{ path: i.path, label: i.label.slice(0, 160) }]);
    return items.length ? [{ label: g.label.slice(0, 80), items }] : [];
  });
}

export function readSidebarPresentation(owner?: string, scope = siteBrandingScope(), now = Date.now()): SidebarPresentationGroup[] {
  if (!scope) return [];
  try {
    const raw = window.sessionStorage.getItem(PREFIX + scope);
    if (!raw || raw.length > 50_000) return [];
    const s = JSON.parse(raw);
    return s.version !== 1 || s.scope !== scope || !Number.isFinite(s.at) || s.at > now || now - s.at > MAX_AGE || (owner !== undefined && s.owner !== owner) ? [] : normalize(s.groups);
  } catch { return []; }
}
export function saveSidebarPresentation(owner: string, groups: SidebarPresentationGroup[], scope = siteBrandingScope(), now = Date.now()) {
  if (scope && owner) try { window.sessionStorage.setItem(PREFIX + scope, JSON.stringify({ version: 1, scope, owner, at: now, groups: normalize(groups) })); } catch {}
}
export function clearSidebarPresentation(scope = siteBrandingScope()) {
  if (scope) try { window.sessionStorage.removeItem(PREFIX + scope); } catch {}
}
