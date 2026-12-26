import { act, type ReactElement } from "react";
import { createRoot } from "react-dom/client";
import { Window } from "happy-dom";

const DOM_KEYS = [
  "window", "document", "location", "history", "navigator", "localStorage", "sessionStorage",
  "HTMLElement", "HTMLInputElement", "HTMLTextAreaElement", "Element", "Node", "Event",
  "MouseEvent", "KeyboardEvent", "MutationObserver", "ResizeObserver", "ShadowRoot",
  "DocumentFragment", "getComputedStyle", "requestAnimationFrame", "cancelAnimationFrame",
  "CSS", "addEventListener", "removeEventListener",
] as const;

export async function withDom<T>(fn: (win: Window) => Promise<T> | T, reducedMotion = false): Promise<T> {
  const win = new Window({ url: "https://panel.example.com/" });
  const prevAct = (globalThis as any).IS_REACT_ACT_ENVIRONMENT, saved = new Map<string, PropertyDescriptor | undefined>(), mmListeners = new Set<() => void>();
  let reduced = reducedMotion;
  (win as any).matchMedia = (q: string) => ({ matches: q.includes("prefers-reduced-motion") ? reduced : false, media: q, addEventListener: (_: string, cb: () => void) => mmListeners.add(cb), removeEventListener: (_: string, cb: () => void) => mmListeners.delete(cb) });
  (win as any).__setReducedMotion = (next: boolean) => { reduced = next; mmListeners.forEach((l) => l()); };
  for (const k of DOM_KEYS) {
    saved.set(k, Object.getOwnPropertyDescriptor(globalThis, k));
    const val = k === "ResizeObserver" ? class { observe() {} unobserve() {} disconnect() {} }
      : k === "requestAnimationFrame" ? (cb: FrameRequestCallback) => setTimeout(() => cb(Date.now()), 0)
      : k === "cancelAnimationFrame" ? (id: number) => clearTimeout(id)
      : k === "addEventListener" || k === "removeEventListener" ? (win as any)[k].bind(win) : (win as any)[k];
    Object.defineProperty(globalThis, k, { configurable: true, writable: true, value: val });
  }
  (globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;
  const overlay = win.document.createElement("div"); overlay.id = "justforward-overlay-root"; win.document.body.appendChild(overlay);
  try { return await fn(win); } finally {
    (globalThis as any).IS_REACT_ACT_ENVIRONMENT = prevAct;
    for (const [k, desc] of saved) if (desc) Object.defineProperty(globalThis, k, desc); else delete (globalThis as any)[k];
    win.close();
  }
}

export async function renderDom(win: Window, element: ReactElement) {
  const container = win.document.createElement("div"); win.document.body.appendChild(container);
  const root = createRoot(container as unknown as Element);
  await act(async () => { root.render(element); });
  return {
    container,
    rerender: async (next: ReactElement) => { await act(async () => { root.render(next); }); },
    unmount: async () => { await act(async () => { root.unmount(); }); container.remove(); },
  };
}
