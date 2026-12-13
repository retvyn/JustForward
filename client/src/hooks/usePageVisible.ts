import { useSyncExternalStore } from "react";

function subscribeVisibility(onChange: () => void) {
  if (typeof document === "undefined") return () => {};
  document.addEventListener("visibilitychange", onChange);
  return () => document.removeEventListener("visibilitychange", onChange);
}

function getVisibilitySnapshot() {
  return typeof document === "undefined" ? true : document.visibilityState === "visible";
}

export function usePageVisible(serverSnapshot = true) {
  return useSyncExternalStore(subscribeVisibility, getVisibilitySnapshot, () => serverSnapshot);
}
