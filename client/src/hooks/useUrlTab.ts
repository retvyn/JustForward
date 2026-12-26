import { useCallback, useMemo, useReducer } from "react";
import { useLocation, useSearch } from "wouter";

type UseUrlTabOptions<T extends string> = { values: readonly T[]; defaultValue: T; storageKey?: string; queryKey?: string; clearDefaultFromUrl?: boolean };
const readTab = (k?: string) => { if (!k || typeof window === "undefined") return null; try { return window.localStorage.getItem(k); } catch { return null; } };
const writeTab = (k: string | undefined, v: string) => { if (k && typeof window !== "undefined") try { window.localStorage.setItem(k, v); } catch {} };

export function useUrlTab<T extends string>({ values, defaultValue, storageKey, queryKey = "tab", clearDefaultFromUrl = true }: UseUrlTabOptions<T>) {
  const [pathname, setLocation] = useLocation(), search = useSearch();
  const [, bump] = useReducer((n: number) => n + 1, 0);
  const location = `${pathname}${search ? `?${search}` : ""}`;
  const allowed = useMemo(() => new Set<T>(values), [values.join("\0")]);
  const coerce = useCallback((v: unknown): T | null => (allowed.has(String(v || "") as T) ? (String(v) as T) : null), [allowed]);
  const tab: T = coerce(new URLSearchParams(search).get(queryKey)) || coerce(readTab(storageKey)) || defaultValue;
  const setTab = useCallback((nextValue: T | string) => {
    const next = coerce(nextValue) || defaultValue;
    const prevStored = readTab(storageKey);
    writeTab(storageKey, next);
    const params = new URLSearchParams(search);
    if (clearDefaultFromUrl && next === defaultValue) params.delete(queryKey);
    else params.set(queryKey, next);
    const qs = params.toString(), nextLoc = `${pathname || "/"}${qs ? `?${qs}` : ""}`;
    if (nextLoc !== location) setLocation(nextLoc);
    else if (storageKey && prevStored !== next) bump();
  }, [clearDefaultFromUrl, coerce, defaultValue, location, pathname, queryKey, search, setLocation, storageKey]);
  return [tab, setTab] as const;
}
