import { useEffect, useRef, useState, type RefObject } from "react";
import { createPortal } from "react-dom";
import { t } from "@/i18n";
import { floatingScrollbarLayout, type FloatingScrollbarLayout, type ScrollViewport } from "@/lib/floatingTableScrollbar";

const thumbMetrics = (l: FloatingScrollbarLayout, offset: number) => {
  const range = l.contentWidth - l.width, thumbWidth = Math.max(32, (l.width * l.width) / l.contentWidth), travel = l.width - thumbWidth;
  return { range, thumbWidth, travel, thumbX: range > 0 ? Math.min(travel, Math.max(0, (offset / range) * travel)) : 0 };
};

export default function FloatingTableScrollbar({ target, enabled }: { target: RefObject<HTMLDivElement | null>; enabled: boolean }) {
  const drag = useRef<{ pointer: number; x: number; offset: number; scale: number } | null>(null);
  const barRef = useRef<HTMLDivElement | null>(null), thumbRef = useRef<HTMLDivElement | null>(null);
  const layoutRef = useRef<FloatingScrollbarLayout | null>(null), offsetRef = useRef(0);
  const [layout, setLayout] = useState<FloatingScrollbarLayout | null>(null);
  layoutRef.current = layout;

  const paintThumb = (nextOffset: number, active: FloatingScrollbarLayout | null = layoutRef.current) => {
    offsetRef.current = nextOffset;
    if (!active) return;
    if (thumbRef.current) thumbRef.current.style.transform = `translate3d(${thumbMetrics(active, nextOffset).thumbX}px, 0, 0)`;
    if (barRef.current) barRef.current.setAttribute("aria-valuenow", String(Math.round(nextOffset)));
  };

  useEffect(() => {
    const scroller = target.current;
    if (!enabled || !scroller) return;
    let frame = 0;
    const ancestors: HTMLElement[] = [];
    for (let node = scroller.parentElement; node; node = node.parentElement) ancestors.push(node);
    const clipped = ancestors.map((node) => { const s = getComputedStyle(node); return { node, x: /auto|scroll|hidden|clip/.test(s.overflowX), y: /auto|scroll|hidden|clip/.test(s.overflowY) }; }).filter((i) => i.x || i.y);
    const syncFromTable = (next?: FloatingScrollbarLayout | null) => paintThumb(scroller.scrollLeft, next !== undefined ? next : layoutRef.current);
    const measure = () => {
      frame = 0;
      const v = window.visualViewport;
      const viewport: ScrollViewport = { left: v?.offsetLeft ?? 0, top: v?.offsetTop ?? 0, right: (v?.offsetLeft ?? 0) + (v?.width ?? document.documentElement.clientWidth), bottom: (v?.offsetTop ?? 0) + (v?.height ?? window.innerHeight) };
      for (const { node, x, y } of clipped) {
        if (node === document.body || node === document.documentElement) continue;
        const b = node.getBoundingClientRect();
        if (x) { viewport.left = Math.max(viewport.left, b.left + node.clientLeft); viewport.right = Math.min(viewport.right, b.left + node.clientLeft + node.clientWidth); }
        if (y) { viewport.top = Math.max(viewport.top, b.top + node.clientTop); viewport.bottom = Math.min(viewport.bottom, b.top + node.clientTop + node.clientHeight); }
      }
      const b = scroller.getBoundingClientRect();
      const next = floatingScrollbarLayout({ rect: { left: b.left + scroller.clientLeft, right: b.left + scroller.clientLeft + scroller.clientWidth, top: b.top, bottom: b.bottom }, viewport, clientWidth: scroller.clientWidth, scrollWidth: scroller.scrollWidth });
      layoutRef.current = next;
      setLayout((p) => (p?.left === next?.left && p?.top === next?.top && p?.width === next?.width && p?.contentWidth === next?.contentWidth ? p : next));
      syncFromTable(next);
    };
    const schedule = () => { if (!frame) frame = requestAnimationFrame(measure); };
    const onScroll = (event: Event) => { if (event.target === scroller) syncFromTable(); schedule(); };
    const resize = new ResizeObserver(schedule), intersection = new IntersectionObserver(schedule);
    for (const node of [scroller, ...ancestors, ...(scroller.firstElementChild ? [scroller.firstElementChild] : [])]) resize.observe(node);
    intersection.observe(scroller);
    document.addEventListener("scroll", onScroll, { capture: true, passive: true });
    for (const ev of ["transitionend", "animationend"] as const) document.addEventListener(ev, schedule, true);
    window.addEventListener("resize", schedule);
    window.visualViewport?.addEventListener("resize", schedule);
    window.visualViewport?.addEventListener("scroll", schedule);
    schedule();
    return () => {
      cancelAnimationFrame(frame); resize.disconnect(); intersection.disconnect();
      document.removeEventListener("scroll", onScroll, true);
      for (const ev of ["transitionend", "animationend"] as const) document.removeEventListener(ev, schedule, true);
      window.removeEventListener("resize", schedule); window.visualViewport?.removeEventListener("resize", schedule); window.visualViewport?.removeEventListener("scroll", schedule);
    };
  }, [target, enabled]);

  if (!enabled || !layout) return null;
  const { range, thumbWidth, travel, thumbX } = thumbMetrics(layout, offsetRef.current);
  const moveTo = (v: number) => { if (!target.current) return; target.current.scrollLeft = Math.max(0, Math.min(range, v)); paintThumb(target.current.scrollLeft, layout); };
  return createPortal(
    <div ref={barRef} data-floating-table-scrollbar="" tabIndex={0} role="scrollbar" aria-label={t("左右滚动表格")} aria-orientation="horizontal" aria-controls={target.current?.id} aria-valuemin={0} aria-valuemax={Math.round(range)} aria-valuenow={Math.round(offsetRef.current)} className="floating-table-scrollbar" style={{ left: layout.left, top: layout.top, width: layout.width }}
      onPointerDown={(event) => {
        if (event.button !== 0 || travel <= 0) return;
        event.preventDefault(); event.currentTarget.focus({ preventScroll: true });
        const x = event.clientX - event.currentTarget.getBoundingClientRect().left, thumbLeft = range > 0 ? Math.min(travel, (offsetRef.current / range) * travel) : 0;
        if (x < thumbLeft || x > thumbLeft + thumbWidth) moveTo(((x - thumbWidth / 2) / travel) * range);
        drag.current = { pointer: event.pointerId, x: event.clientX, offset: target.current?.scrollLeft ?? 0, scale: range / travel };
        event.currentTarget.setPointerCapture(event.pointerId);
      }}
      onPointerMove={(event) => { const a = drag.current; if (a?.pointer === event.pointerId) moveTo(a.offset + (event.clientX - a.x) * a.scale); }}
      onPointerUp={(event) => { drag.current = null; if (event.currentTarget.hasPointerCapture(event.pointerId)) event.currentTarget.releasePointerCapture(event.pointerId); }}
      onPointerCancel={() => { drag.current = null; }} onLostPointerCapture={() => { drag.current = null; }}
      onKeyDown={(event) => { const cur = target.current?.scrollLeft ?? 0, page = target.current?.clientWidth ?? layout.width, next = { ArrowLeft: cur - 40, ArrowRight: cur + 40, PageUp: cur - page, PageDown: cur + page, Home: 0, End: range }[event.key]; if (next !== undefined) { event.preventDefault(); moveTo(next); } }}>
      <div ref={thumbRef} className="floating-table-scrollbar-thumb" style={{ width: thumbWidth, left: 0, transform: `translate3d(${thumbX}px, 0, 0)` }} />
    </div>, document.body,
  );
}
