import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useState, type ReactNode } from "react";

export type Theme = "dark" | "light" | "system";
const ThemeCtx = createContext<{ theme: Theme; resolvedTheme: "dark" | "light"; setTheme: (t: Theme) => void }>({ theme: "light", resolvedTheme: "light", setTheme: () => null });
const normTheme = (v: string | null | undefined, fb: Theme): Theme => (v === "dark" || v === "light" || v === "system" ? v : fb);
const resolveTheme = (t: Theme): "dark" | "light" => (t !== "system" ? t : typeof window !== "undefined" && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");

export function ThemeProvider({ children, defaultTheme = "light", storageKey = "justforward-theme" }: { children: ReactNode; defaultTheme?: Theme; storageKey?: string }) {
  const [theme, setThemeState] = useState<Theme>(() => { if (typeof window === "undefined") return defaultTheme; try { return normTheme(localStorage.getItem(storageKey), defaultTheme); } catch { return defaultTheme; } });
  const [sysTheme, setSysTheme] = useState<"dark" | "light">(() => resolveTheme("system"));
  const resolvedTheme = theme === "system" ? sysTheme : resolveTheme(theme);
  useEffect(() => {
    if (typeof window === "undefined") return;
    const m = window.matchMedia("(prefers-color-scheme: dark)"), sync = () => setSysTheme(m.matches ? "dark" : "light");
    sync(); m.addEventListener("change", sync);
    return () => m.removeEventListener("change", sync);
  }, []);
  useLayoutEffect(() => {
    const r = window.document.documentElement;
    r.classList.remove("light", "dark"); r.classList.add(resolvedTheme);
    r.dataset.mode = resolvedTheme; r.setAttribute("data-theme", resolvedTheme); r.style.colorScheme = resolvedTheme;
    document.querySelector('meta[name="theme-color"]')?.setAttribute("content", resolvedTheme === "dark" ? "#0a0a0a" : "#fafafa");
  }, [resolvedTheme]);
  const setTheme = useCallback((next: Theme) => { if (next === theme) return; try { localStorage.setItem(storageKey, next); } catch {} setThemeState(next); }, [storageKey, theme]);
  return <ThemeCtx.Provider value={useMemo(() => ({ theme, resolvedTheme, setTheme }), [resolvedTheme, setTheme, theme])}>{children}</ThemeCtx.Provider>;
}
export const useTheme = () => { const ctx = useContext(ThemeCtx); if (!ctx) throw new Error("useTheme must be used within a ThemeProvider"); return ctx; };
