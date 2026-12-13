import { useCallback, useEffect, useMemo, useState } from "react";
import { useLocation, useSearch } from "wouter";

type UseUrlTabOptions<T extends string> = { values: readonly T[]; defaultValue: T; storageKey?: string; queryKey?: string; clearDefaultFromUrl?: boolean };
const readTab = (k?: string) => { if (!k || typeof window === "undefined") return null; try { return window.localStorage.getItem(k); } catch { return null; } };
const writeTab = (k: string | undefined, v: string) => { if (k && typeof window !== "undefined") try { window.localStorage.setItem(k, v); } catch {} };

export function useUrlTab<T extends string>({ values, defaultValue, storageKey, queryKey = "tab", clearDefaultFromUrl = true }: UseUrlTabOptions<T>) {
  const [pathname, setLocation] = useLocation(), search = useSearch();
  const location = `${pathname}${search ? `?${search}` : ""}`;
  const allowed = useMemo(() => new Set<T>(values), [values.join("\0")]);
  const coerce = useCallback((v: unknown): T | null => (allowed.has(String(v || "") as T) ? (String(v) as T) : null), [allowed]);
  const resolve = useCallback(() => coerce(new URLSearchParams(location.split("?")[1] || "").get(queryKey)) || coerce(readTab(storageKey)) || defaultValue, [coerce, defaultValue, location, queryKey, storageKey]);
  const [tab, setTabState] = useState<T>(() => resolve());

  useEffect(() => { const next = resolve(); setTabState((c) => (c === next ? c : next)); writeTab(storageKey, next); }, [resolve, storageKey]);
  const setTab = useCallback((nextValue: T | string) => {
    const next = coerce(nextValue) || defaultValue;
    setTabState(next); writeTab(storageKey, next);
    const [path, query = ""] = location.split("?"), params = new URLSearchParams(query);
    if (clearDefaultFromUrl && next === defaultValue) params.delete(queryKey); else params.set(queryKey, next);
    const qs = params.toString(), nextLoc = `${path || "/"}${qs ? `?${qs}` : ""}`;
    if (nextLoc !== location) setLocation(nextLoc);
  }, [clearDefaultFromUrl, coerce, defaultValue, location, queryKey, setLocation, storageKey]);
  return [tab, setTab] as const;
}
