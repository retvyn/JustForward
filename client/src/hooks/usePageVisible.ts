import { useSyncExternalStore } from "react";

const subscribe = (onChange: () => void) => {
  if (typeof document === "undefined") return () => {};
  document.addEventListener("visibilitychange", onChange);
  return () => document.removeEventListener("visibilitychange", onChange);
};
const snapshot = () => (typeof document === "undefined" ? true : document.visibilityState === "visible");
export const usePageVisible = (serverSnapshot = true) => useSyncExternalStore(subscribe, snapshot, () => serverSnapshot);
