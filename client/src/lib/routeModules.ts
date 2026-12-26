import type { ComponentType } from "react";
import { canPrefetchClientRoute, resolveClientRoute, type ClientPage } from "@shared/clientRoutes";

type Mod = { default: ComponentType<any> };
type Snapshot = { status: "idle" | "loading" | "ready" | "error"; value?: Mod };
type Resource = { getSnapshot: () => Snapshot; subscribe: (fn: () => void) => () => void; load: () => Promise<void> };

const imports: Record<ClientPage, () => Promise<Mod>> = {
  Login: () => import("../pages/Login"), Home: () => import("../pages/Home"), Hosts: () => import("../pages/Hosts"),
  Rules: () => import("../pages/Rules"), LookingGlass: () => import("../pages/LookingGlass"), Tunnels: () => import("../pages/Tunnels"),
  Users: () => import("../pages/Users"), Settings: () => import("../pages/Settings"), Operations: () => import("../pages/Operations"),
};
const resources = new Map<ClientPage, Resource>();
export function getRouteModule(page: ClientPage): Resource {
  let res = resources.get(page);
  if (!res) {
    let snap: Snapshot = { status: "idle" }, pending: Promise<void> | undefined;
    const listeners = new Set<() => void>(), pub = (next: Snapshot) => { snap = next; listeners.forEach((l) => l()); };
    res = {
      getSnapshot: () => snap,
      subscribe: (l) => { listeners.add(l); return () => { listeners.delete(l); }; },
      load: () => pending || (snap.status === "ready" ? Promise.resolve() : (pub({ status: "loading" }), pending = Promise.resolve().then(imports[page]).then((value) => pub({ status: "ready", value }), () => pub({ status: "error" })).finally(() => { pending = undefined; }))),
    };
    resources.set(page, res);
  }
  return res;
}
export function prefetchRoute(location: string, role?: string) {
  if (!canPrefetchClientRoute(location, role)) return;
  const conn = (navigator as Navigator & { connection?: { saveData?: boolean; effectiveType?: string } }).connection;
  if (!navigator.onLine || conn?.saveData || /(^|-)2g$/.test(conn?.effectiveType || "")) return;
  void getRouteModule(resolveClientRoute(location)!.page).load();
}
