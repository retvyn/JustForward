import type { ComponentType } from "react";
import { canPrefetchClientRoute, resolveClientRoute, type ClientPage } from "../../../shared/clientRoutes";
import { createModuleResource } from "./moduleResource";

const imports = {
  Login: () => import("../pages/Login"),
  Home: () => import("../pages/Home"),
  Hosts: () => import("../pages/Hosts"),
  Rules: () => import("../pages/Rules"),
  LookingGlass: () => import("../pages/LookingGlass"),
  Tunnels: () => import("../pages/Tunnels"),
  Users: () => import("../pages/Users"),
  Settings: () => import("../pages/Settings"),
  Operations: () => import("../pages/Operations"),
} satisfies Record<ClientPage, () => Promise<{ default: ComponentType<any> }>>;

const resources = new Map<ClientPage, ReturnType<typeof createModuleResource<{ default: ComponentType<any> }>>>();
export function getRouteModule(page: ClientPage) {
  let resource = resources.get(page);
  if (!resource) {
    resource = createModuleResource<{ default: ComponentType<any> }>(imports[page]);
    resources.set(page, resource);
  }
  return resource;
}

export function prefetchRoute(location: string, role?: string) {
  if (!canPrefetchClientRoute(location, role)) return;
  const connection = (navigator as Navigator & { connection?: { saveData?: boolean; effectiveType?: string } }).connection;
  if (!navigator.onLine || connection?.saveData || /(^|-)2g$/.test(connection?.effectiveType || "")) return;
  const route = resolveClientRoute(location)!;
  void getRouteModule(route.page).load();
}
