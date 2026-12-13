export const clientRoutes = [
  { path: "/login", page: "Login", dashboard: false }, { path: "/", page: "Home", dashboard: true },
  { path: "/hosts", page: "Hosts", dashboard: true, admin: true }, { path: "/tunnels", page: "Tunnels", dashboard: true },
  { path: "/rules", page: "Rules", dashboard: true }, { path: "/operations", page: "Operations", dashboard: true, admin: true },
  { path: "/users", page: "Users", dashboard: true, admin: true }, { path: "/looking-glass", page: "LookingGlass", dashboard: true, admin: true },
  { path: "/settings", page: "Settings", dashboard: true, admin: true },
] as const;

export type ClientPage = (typeof clientRoutes)[number]["page"];
export const resolveClientRoute = (location: string) => {
  const raw = location.split(/[?#]/, 1)[0];
  const p = raw.length > 1 ? raw.replace(/\/+$/, "") || "/" : raw;
  return clientRoutes.find((r) => p === r.path);
};
export const canPrefetchClientRoute = (location: string, role?: string) => {
  const r = resolveClientRoute(location);
  return !!r && (!r.dashboard || !!role) && (!("admin" in r) || role === "admin");
};
