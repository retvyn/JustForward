import { createContext, useContext, useEffect, useLayoutEffect, useState, type ReactNode } from "react";

const MotionEnabledContext = createContext(true);
export const useMotionEnabled = () => useContext(MotionEnabledContext);
const motionAllowed = () => typeof document !== "undefined" && !document.hidden && !window.matchMedia("(prefers-reduced-motion: reduce)").matches;

export default function MotionPolicy({ children }: { children: ReactNode }) {
  const [enabled, setEnabled] = useState(motionAllowed);
  useLayoutEffect(() => { document.documentElement.removeAttribute("data-justforward-motion-disabled"); }, []);
  useEffect(() => {
    const root = document.documentElement, media = window.matchMedia("(prefers-reduced-motion: reduce)");
    const update = () => { root.toggleAttribute("data-justforward-motion-paused", document.hidden); setEnabled(motionAllowed()); };
    update(); document.addEventListener("visibilitychange", update); media.addEventListener("change", update);
    return () => { document.removeEventListener("visibilitychange", update); media.removeEventListener("change", update); root.removeAttribute("data-justforward-motion-paused"); };
  }, []);
  return <MotionEnabledContext.Provider value={enabled}>{children}</MotionEnabledContext.Provider>;
}
