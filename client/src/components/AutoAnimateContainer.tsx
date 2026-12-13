import autoAnimate from "@formkit/auto-animate";
import { type ComponentPropsWithoutRef, type ElementType, type ReactNode, useCallback, useLayoutEffect, useRef } from "react";
import { cn } from "@/lib/utils";
import { useMotionEnabled } from "./MotionPolicy";

type AutoAnimateContainerProps<T extends ElementType = "div"> = { as?: T; children: ReactNode; className?: string; duration?: number; layout?: boolean } & Omit<ComponentPropsWithoutRef<T>, "as" | "children" | "className">;
const GRID_RE = /\bstandard-card-grid(?:-compact)?\b/, LAYOUT_CHILD_LIMIT = 36, EASING = "cubic-bezier(0.22, 1, 0.36, 1)";
const isDialogMotionLocked = () => typeof document !== "undefined" && (document.body.hasAttribute("data-dialog-motion-lock") || document.body.hasAttribute("data-dialog-scroll-lock") || document.body.hasAttribute("data-scroll-locked") || Date.now() < Number(document.body.dataset.dialogMotionLockUntil || "0"));
const visibleChildren = (el: Element) => Array.from(el.children).filter((c): c is HTMLElement => c instanceof HTMLElement && window.getComputedStyle(c).display !== "none");
const measureChildren = (el: Element) => new Map<Element, DOMRect>(visibleChildren(el).map((c) => [c, c.getBoundingClientRect()]));

export default function AutoAnimateContainer<T extends ElementType = "div">({ as, children, className, duration = 180, layout, ...props }: AutoAnimateContainerProps<T>) {
  const motionEnabled = useMotionEnabled(), elementRef = useRef<Element | null>(null), prevRectsRef = useRef<Map<Element, DOMRect>>(new Map());
  const frameRef = useRef<number | null>(null), animsRef = useRef<WeakMap<Element, Animation>>(new WeakMap());
  const Component = (as || "div") as ElementType, animateLayout = layout ?? GRID_RE.test(className || "");
  const setRef = useCallback((node: Element | null) => { elementRef.current = node; }, []);

  useLayoutEffect(() => {
    const el = elementRef.current;
    if (!motionEnabled) { Array.from(el?.children || []).forEach((c) => c.getAnimations?.().forEach((a) => a.cancel())); return; }
    if (!(el instanceof HTMLElement) || animateLayout) return;
    const ctrl = autoAnimate(el, (node, action, oldC, newC) => new KeyframeEffect(node,
      action === "add" ? [{ transform: "scale(0.97)", opacity: 0 }, { transform: "scale(1)", opacity: 1 }]
        : action === "remove" ? [{ transform: "scale(1)", opacity: 1 }, { transform: "scale(0.97)", opacity: 0 }]
          : [{ transform: `translate3d(${(oldC?.left ?? 0) - (newC?.left ?? 0)}px, ${(oldC?.top ?? 0) - (newC?.top ?? 0)}px, 0)` }, { transform: "translate3d(0, 0, 0)" }],
      { duration, easing: EASING }));
    return () => ctrl.destroy?.();
  }, [animateLayout, duration, motionEnabled, as]);

  useLayoutEffect(() => {
    const el = elementRef.current;
    if (!motionEnabled || !animateLayout || !el || typeof window === "undefined" || typeof ResizeObserver === "undefined") { prevRectsRef.current = new Map(); return; }
    const run = () => {
      if (visibleChildren(el).length > LAYOUT_CHILD_LIMIT) { prevRectsRef.current = new Map(); return; }
      if (isDialogMotionLocked()) { prevRectsRef.current = measureChildren(el); return; }
      const prevRects = prevRectsRef.current, visibleRects = measureChildren(el), active = new Set<Element>();
      Array.from(el.children).forEach((c) => { if (animsRef.current.has(c)) active.add(c); animsRef.current.get(c)?.cancel(); });
      const nextRects = measureChildren(el);
      if (prevRects.size > 0) nextRects.forEach((next, child) => {
        const prev = active.has(child) ? visibleRects.get(child) : prevRects.get(child);
        if (!prev || typeof (child as HTMLElement).animate !== "function") return;
        const dx = prev.left - next.left, dy = prev.top - next.top;
        if (Math.abs(dx) < 0.5 && Math.abs(dy) < 0.5) return;
        const anim = (child as HTMLElement).animate([{ transform: `translate(${dx}px, ${dy}px)`, transformOrigin: "top left" }, { transform: "none", transformOrigin: "top left" }], { duration, easing: EASING });
        animsRef.current.set(child, anim);
        const clear = () => { if (animsRef.current.get(child) === anim) animsRef.current.delete(child); };
        anim.onfinish = () => { clear(); anim.cancel(); }; anim.oncancel = clear;
      });
      prevRectsRef.current = nextRects;
    };
    run();
    const observer = new ResizeObserver(() => {
      if (frameRef.current !== null) window.cancelAnimationFrame(frameRef.current);
      frameRef.current = window.requestAnimationFrame(() => { frameRef.current = null; run(); });
    });
    observer.observe(el);
    return () => {
      observer.disconnect();
      if (frameRef.current !== null) window.cancelAnimationFrame(frameRef.current);
      frameRef.current = null; prevRectsRef.current = new Map();
      Array.from(el.children).forEach((c) => animsRef.current.get(c)?.cancel());
    };
  }, [animateLayout, duration, motionEnabled]);

  return <Component ref={setRef} className={cn(className)} {...props}>{children}</Component>;
}
