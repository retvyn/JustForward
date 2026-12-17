import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useState, type ReactNode } from "react";

export type Theme = "dark" | "light" | "system";
interface ThemeState { theme: Theme; resolvedTheme: "dark" | "light"; setTheme: (t: Theme) => void }
const ThemeCtx = createContext<ThemeState>({ theme: "light", resolvedTheme: "light", setTheme: () => null });
const normTheme = (v: string | null | undefined, fb: Theme): Theme => (v === "dark" || v === "light" || v === "system" ? v : fb);
const resolveTheme = (t: Theme): "dark" | "light" => t !== "system" ? t : (typeof window !== "undefined" && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");

export function ThemeProvider({ children, defaultTheme = "light", storageKey = "justforward-theme" }: { children: ReactNode; defaultTheme?: Theme; storageKey?: string }) {
  const [theme, setThemeState] = useState<Theme>(() => {
    if (typeof window === "undefined") return defaultTheme;
    try { return normTheme(localStorage.getItem(storageKey), defaultTheme); } catch { return defaultTheme; }
  });
  const [sysTheme, setSysTheme] = useState<"dark" | "light">(() => resolveTheme("system"));
  const resolvedTheme = theme === "system" ? sysTheme : resolveTheme(theme);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const m = window.matchMedia("(prefers-color-scheme: dark)"), sync = () => setSysTheme(m.matches ? "dark" : "light");
    sync(); m.addEventListener("change", sync);
    return () => m.removeEventListener("change", sync);
  }, []);
  useLayoutEffect(() => {
    const root = window.document.documentElement;
    root.classList.remove("light", "dark"); root.classList.add(resolvedTheme);
    root.dataset.mode = resolvedTheme; root.setAttribute("data-theme", resolvedTheme); root.style.colorScheme = resolvedTheme;
    const tc = document.querySelector('meta[name="theme-color"]');
    if (tc) tc.setAttribute("content", resolvedTheme === "dark" ? "#0a0a0a" : "#fafafa");
  }, [resolvedTheme]);
  const setTheme = useCallback((next: Theme) => {
    if (next === theme) return;
    try { localStorage.setItem(storageKey, next); } catch {}
    setThemeState(next);
  }, [storageKey, theme]);
  const value = useMemo(() => ({ theme, resolvedTheme, setTheme }), [resolvedTheme, setTheme, theme]);
  return <ThemeCtx.Provider value={value}>{children}</ThemeCtx.Provider>;
}

export const useTheme = () => {
  const ctx = useContext(ThemeCtx);
  if (!ctx) throw new Error("useTheme must be used within a ThemeProvider");
  return ctx;
};
