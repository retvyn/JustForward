import { createContext, useContext, useEffect, useLayoutEffect, useState, type ReactNode } from "react";
import { applyMotionPreference, canAnimate } from "@/lib/motionPreference";

export const MotionEnabledContext = createContext(true);
export const useMotionEnabled = () => useContext(MotionEnabledContext);
const motionAllowed = () => typeof document !== "undefined" && canAnimate(true, document.hidden, window.matchMedia("(prefers-reduced-motion: reduce)").matches);

export default function MotionPolicy({ children }: { children: ReactNode }) {
  const [enabled, setEnabled] = useState(motionAllowed);
  useLayoutEffect(() => { applyMotionPreference(document.documentElement); }, []);
  useEffect(() => {
    const root = document.documentElement, media = window.matchMedia("(prefers-reduced-motion: reduce)");
    const update = () => { root.toggleAttribute("data-justforward-motion-paused", document.hidden); setEnabled(motionAllowed()); };
    update();
    document.addEventListener("visibilitychange", update);
    media.addEventListener("change", update);
    return () => { document.removeEventListener("visibilitychange", update); media.removeEventListener("change", update); root.removeAttribute("data-justforward-motion-paused"); };
  }, []);
  return <MotionEnabledContext.Provider value={enabled}>{children}</MotionEnabledContext.Provider>;
}
