import { useLayoutEffect, useRef, type ReactNode } from "react";
import { useMotionEnabled } from "@/components/MotionPolicy";

export function ContentTransition({ transitionKey, className, children }: { transitionKey: string; className?: string; children: ReactNode }) {
  const enabled = useMotionEnabled();
  const elementRef = useRef<HTMLDivElement>(null), prevKeyRef = useRef(transitionKey);
  useLayoutEffect(() => {
    const changed = prevKeyRef.current !== transitionKey;
    prevKeyRef.current = transitionKey;
    const el = elementRef.current;
    if (!changed || !enabled || !el || typeof el.animate !== "function") return;
    const anim = el.animate([{ transform: "translateY(4px)" }, { transform: "none" }], { duration: 180, easing: "cubic-bezier(0.22, 1, 0.36, 1)" });
    anim.onfinish = () => anim.cancel();
    return () => anim.cancel();
  }, [enabled, transitionKey]);
  return <div ref={elementRef} data-content-transition="" className={className}>{children}</div>;
}
