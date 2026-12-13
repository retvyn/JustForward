type Point = { x: number; y: number };
type SwipeStart = Point & { open: boolean; side: "left" | "right"; viewportWidth: number };
const EDGE_WIDTH = 72, DIRECTION_SLOP = 10, SWIPE_DISTANCE = 56, HORIZONTAL_RATIO = 1.35;
const IGNORE_TARGET = 'input, textarea, select, [contenteditable]:not([contenteditable="false"]), [role="slider"], canvas, video, .recharts-wrapper, [data-sidebar-swipe-ignore]';

export function createSidebarSwipeRecognizer() {
  let start: SwipeStart | null = null, claimed = false;
  const cancel = () => { start = null; claimed = false; };
  const move = (p: Point) => {
    if (!start) return false;
    const dx = p.x - start.x, dy = p.y - start.y, x = Math.abs(dx), y = Math.abs(dy), dir = (start.side === "left" ? 1 : -1) * (start.open ? -1 : 1);
    if (!claimed) {
      if (Math.max(x, y) < DIRECTION_SLOP) return false;
      if (y > x || dx * dir < 0 || (Math.max(x, y) > 24 && x < y * HORIZONTAL_RATIO)) { cancel(); return false; }
      if (x >= y * HORIZONTAL_RATIO) claimed = true;
    }
    return claimed;
  };
  return {
    start(v: SwipeStart) { cancel(); const fromEdge = v.side === "left" ? v.x : v.viewportWidth - v.x; if (v.open || (fromEdge >= 0 && fromEdge <= Math.min(EDGE_WIDTH, v.viewportWidth * 0.2))) start = v; return start !== null; },
    move,
    end(p: Point): { claimed: boolean; open: boolean | null } {
      move(p);
      const a = start, res = { claimed, open: a && claimed && Math.abs(p.x - a.x) >= SWIPE_DISTANCE && Math.abs(p.x - a.x) >= Math.abs(p.y - a.y) * HORIZONTAL_RATIO && (p.x - a.x) * (a.side === "left" ? 1 : -1) * (a.open ? -1 : 1) > 0 ? !a.open : null };
      cancel(); return res;
    },
    cancel,
  };
}

function canStartFrom(target: EventTarget | null, doc: Document) {
  if (!(target instanceof Element) || !target.closest("[data-sidebar-wrapper]") || target.closest(IGNORE_TARGET)) return false;
  for (let node: Element | null = target; node && node !== doc.body; node = node.parentElement) if (node.scrollWidth > node.clientWidth + 2 && /^(auto|scroll)$/.test(getComputedStyle(node).overflowX)) return false;
  return true;
}

export function bindSidebarSwipe(doc: Document, options: { side: "left" | "right"; getOpen: () => boolean; onOpenChange: (open: boolean) => void }) {
  const gesture = createSidebarSwipeRecognizer();
  let touchId: number | null = null;
  const blocked = () => Boolean(doc.body.dataset.dialogScrollLock || doc.querySelector('[role="dialog"][data-state="open"], [role="alertdialog"][data-state="open"], [role="menu"][data-state="open"], [role="listbox"][data-state="open"]'));
  const cancel = () => { gesture.cancel(); touchId = null; };
  const onStart = (ev: TouchEvent) => {
    cancel();
    if (ev.touches.length !== 1 || blocked() || !canStartFrom(ev.target, doc)) return;
    const t = ev.touches[0];
    if (gesture.start({ x: t.clientX, y: t.clientY, open: options.getOpen(), side: options.side, viewportWidth: doc.documentElement.clientWidth })) touchId = t.identifier;
  };
  const onMove = (ev: TouchEvent) => {
    if (touchId === null) return;
    if (ev.touches.length !== 1 || blocked() || !ev.cancelable) { cancel(); return; }
    const t = Array.from(ev.touches).find((i) => i.identifier === touchId);
    if (t && gesture.move({ x: t.clientX, y: t.clientY })) ev.preventDefault();
  };
  const onEnd = (ev: TouchEvent) => {
    if (touchId === null) return;
    const t = Array.from(ev.changedTouches).find((i) => i.identifier === touchId);
    if (!t || blocked() || ev.touches.length) { cancel(); return; }
    const res = gesture.end({ x: t.clientX, y: t.clientY });
    touchId = null;
    if (res.claimed && ev.cancelable) ev.preventDefault();
    if (res.open !== null) options.onOpenChange(res.open);
  };
  doc.addEventListener("touchstart", onStart, { capture: true, passive: true });
  doc.addEventListener("touchmove", onMove, { capture: true, passive: false });
  doc.addEventListener("touchend", onEnd, { capture: true, passive: false });
  doc.addEventListener("touchcancel", cancel, { capture: true, passive: true });
  return () => { cancel(); doc.removeEventListener("touchstart", onStart, true); doc.removeEventListener("touchmove", onMove, true); doc.removeEventListener("touchend", onEnd, true); doc.removeEventListener("touchcancel", cancel, true); };
}
