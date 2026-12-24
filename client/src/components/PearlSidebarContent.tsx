import { useLayoutEffect, useRef, type ComponentProps } from "react";
import { SidebarContent, useSidebar } from "@/components/ui/sidebar";
import { cn } from "@/lib/utils";
import { rememberSidebarScroll } from "@/lib/sidebarScroll";
import { useMotionEnabled } from "./MotionPolicy";

type Marker = { left: number; top: number; width: number; height: number; viewport: number; rail: number; mode: string };
let lastMarker: Marker | null = null;
const SCROLL_INPUT_EVENTS = ["wheel", "touchstart", "pointerdown", "keydown"] as const;
const SCROLL_KEYS = ["ArrowUp", "ArrowDown", "PageUp", "PageDown", "Home", "End", " "];

export default function PearlSidebarContent({ activeKey, scrollKey, className, children, ...props }: ComponentProps<typeof SidebarContent> & { activeKey: string; scrollKey: string }) {
  const contentRef = useRef<HTMLDivElement>(null), markerRef = useRef<HTMLSpanElement>(null);
  const { state, isMobile } = useSidebar(), motionEnabled = useMotionEnabled();

  useLayoutEffect(() => {
    const content = contentRef.current, marker = markerRef.current;
    if (!content || !marker) return;
    const scroll = rememberSidebarScroll(content, `${scrollKey}:${isMobile ? "mobile" : state}`);
    const interrupt = (e: Event) => { if (!(e instanceof KeyboardEvent) || SCROLL_KEYS.includes(e.key)) scroll.interrupt(); };
    content.addEventListener("scroll", scroll.save, { passive: true });
    for (const name of SCROLL_INPUT_EVENTS) content.addEventListener(name, interrupt, { passive: true });
    let frame = 0, animation: Animation | undefined, first = true, measured: Marker | null = null, observer: ResizeObserver | null = null, observedActive: HTMLElement | null = null;
    const heights = new WeakMap<Element, number>(), container = content.closest('[data-sidebar="container"]'), reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

    const measure = () => {
      scroll.restore();
      const active = content.querySelector<HTMLElement>('[data-sidebar="menu-button"][data-active="true"]');
      if (observedActive !== active) { if (observedActive) observer?.unobserve(observedActive); observedActive = active; if (active) observer?.observe(active); }
      if (!active) { marker.hidden = true; delete content.dataset.indicatorReady; lastMarker = measured = null; return; }
      const bounds = content.getBoundingClientRect(), target = active.getBoundingClientRect();
      const next: Marker = { left: target.left - bounds.left + content.scrollLeft, top: target.top - bounds.top + content.scrollTop, width: target.width, height: target.height, viewport: window.innerWidth, rail: bounds.width, mode: isMobile ? "mobile" : state };
      if (measured && Object.keys(next).every((k) => next[k as keyof Marker] === measured![k as keyof Marker])) return;
      measured = next; marker.hidden = false;
      const centered = !isMobile && state === "collapsed", cs = getComputedStyle(active), side = centered ? `calc(50% - ${next.width / 2}px)` : `${next.left}px`;
      Object.assign(marker.style, { left: side, right: side, minWidth: `${parseFloat(cs.paddingLeft) + parseFloat(cs.paddingRight)}px`, top: `${next.top}px`, height: `${next.height}px` });
      content.dataset.indicatorReady = "true";
      const prev = lastMarker; animation?.cancel();
      if (first && prev && prev.mode === next.mode && prev.viewport === next.viewport && prev.rail === next.rail && (prev.left !== next.left || prev.top !== next.top || prev.height !== next.height) && motionEnabled && !document.hidden && !reducedMotion.matches && typeof marker.animate === "function") {
        const scaleY = prev.height > 0 && next.height > 0 && prev.height !== next.height ? Number((prev.height / next.height).toFixed(4)) : 1;
        marker.style.transformOrigin = "50% 0";
        animation = marker.animate([{ transform: scaleY !== 1 ? `translate(${prev.left - next.left}px, ${prev.top - next.top}px) scaleY(${scaleY})` : `translate(${prev.left - next.left}px, ${prev.top - next.top}px)` }, { transform: scaleY !== 1 ? "translate(0, 0) scaleY(1)" : "translate(0, 0)" }], { duration: 220, easing: "cubic-bezier(0.2, 0, 0, 1)" });
      }
      lastMarker = next; first = false;
    };
    const schedule = () => { cancelAnimationFrame(frame); frame = requestAnimationFrame(measure); };
    observer = typeof ResizeObserver !== "undefined" ? new ResizeObserver((entries) => {
      let changed = false;
      for (const entry of entries) { const h = entry.contentRect.height; if (heights.get(entry.target) !== h) changed = true; heights.set(entry.target, h); }
      if (changed) schedule();
    }) : null;
    observer?.observe(content); measure();
    const finishResize = (e: Event) => { if (e.target === container && (e as TransitionEvent).propertyName === "width") schedule(); };
    const settle = () => { if (document.hidden || reducedMotion.matches) animation?.cancel(); };
    container?.addEventListener("transitionend", finishResize); container?.addEventListener("transitioncancel", finishResize);
    window.addEventListener("resize", schedule);
    const mutations = new MutationObserver(schedule); mutations.observe(content, { childList: true, subtree: true });
    document.addEventListener("visibilitychange", settle); reducedMotion.addEventListener("change", settle);
    return () => {
      scroll.save(); content.removeEventListener("scroll", scroll.save);
      for (const name of SCROLL_INPUT_EVENTS) content.removeEventListener(name, interrupt);
      cancelAnimationFrame(frame); animation?.cancel(); observer?.disconnect(); mutations.disconnect();
      container?.removeEventListener("transitionend", finishResize); container?.removeEventListener("transitioncancel", finishResize);
      window.removeEventListener("resize", schedule); document.removeEventListener("visibilitychange", settle); reducedMotion.removeEventListener("change", settle);
    };
  }, [activeKey, scrollKey, state, isMobile, motionEnabled]);

  return <SidebarContent ref={contentRef} className={cn("pearl-nav-content", className)} {...props}><span ref={markerRef} className="pearl-nav-indicator" aria-hidden="true" hidden />{children}</SidebarContent>;
}
