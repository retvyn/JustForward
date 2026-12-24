import { useEffect, useLayoutEffect, useRef, useState, type ComponentType, type CSSProperties, type ReactNode } from "react";
import { TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { cn } from "@/lib/utils";
import { useMotionEnabled } from "@/components/MotionPolicy";

export function tabScrollTarget(scrollLeft: number, viewportWidth: number, scrollWidth: number, tabLeft: number, tabWidth: number) {
  const next = tabWidth > viewportWidth || tabLeft < scrollLeft ? tabLeft : tabLeft + tabWidth > scrollLeft + viewportWidth ? tabLeft + tabWidth - viewportWidth : scrollLeft;
  return Math.max(0, Math.min(next, scrollWidth - viewportWidth));
}
export const shouldUseCompactTabs = (availableWidth: number, requiredWidth: number) => availableWidth > 0 && availableWidth < 768 && requiredWidth > availableWidth + 1;
export type SlidingTabItem<T extends string = string> = { value: T; label: string; icon?: ComponentType<{ className?: string }>; badge?: ReactNode; disabled?: boolean };

const TRIGGER_CLASS = "group relative z-10 h-8 min-h-8 min-w-max whitespace-nowrap justify-center gap-2 rounded-[4px] border-0 bg-transparent px-3 text-[13px] font-[450] text-muted-foreground shadow-none ring-0 transition-[transform,color] duration-150 ease-[cubic-bezier(0.2,0,0,1)] hover:bg-transparent hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/30 active:scale-[0.98] [@media(pointer:coarse)]:h-11 motion-reduce:transition-none aria-selected:border-transparent aria-selected:bg-transparent aria-selected:text-foreground aria-selected:shadow-none aria-selected:ring-0 data-[active]:border-transparent data-[active]:bg-transparent data-[active]:text-foreground data-[active]:shadow-none data-[active]:ring-0 [&_svg]:shrink-0";
type SlidingTabsListProps<T extends string> = { items: readonly SlidingTabItem<T>[]; activeValue: T; onValueChange: (value: T) => void; ariaLabel?: string; className?: string; listClassName?: string; triggerClassName?: string; iconClassName?: string; badgeClassName?: string; minItemWidthRem?: number; fullWidth?: boolean };

export function SlidingTabsList<T extends string>({ items, activeValue, onValueChange, ariaLabel, className, listClassName, triggerClassName, iconClassName, badgeClassName, minItemWidthRem = 5.5, fullWidth = false }: SlidingTabsListProps<T>) {
  const count = Math.max(1, items.length), motionEnabled = useMotionEnabled();
  const containerRef = useRef<HTMLDivElement>(null), scrollerRef = useRef<HTMLDivElement>(null), listRef = useRef<HTMLDivElement>(null), indicatorRef = useRef<HTMLSpanElement>(null);
  const prevIndicatorRef = useRef({ left: 0, width: 0 }), animRef = useRef<Animation | null>(null);
  const [indicator, setIndicator] = useState({ left: 0, width: 0 }), [compact, setCompact] = useState(false);
  const selectedItem = items.find((item) => item.value === activeValue);
  const indicatorStyle: CSSProperties = { left: 0, width: indicator.width, transform: `translate3d(${indicator.left}px, 0, 0)`, transformOrigin: "0 50%", opacity: indicator.width > 0 ? 1 : 0 };
  const listStyle: CSSProperties = fullWidth ? { gridTemplateColumns: `repeat(${count}, minmax(0, 1fr))`, width: "100%" } : { gridTemplateColumns: `repeat(${count}, minmax(max-content, auto))`, width: "max-content" };

  useLayoutEffect(() => {
    const el = indicatorRef.current, prev = prevIndicatorRef.current;
    prevIndicatorRef.current = indicator; animRef.current?.cancel(); animRef.current = null;
    if (!motionEnabled || !el || typeof el.animate !== "function" || prev.width <= 0 || indicator.width <= 0 || (prev.left === indicator.left && prev.width === indicator.width)) return;
    animRef.current = el.animate([{ transform: `translate3d(${prev.left}px, 0, 0) scaleX(${prev.width / indicator.width})` }, { transform: `translate3d(${indicator.left}px, 0, 0) scaleX(1)` }], { duration: 180, easing: "cubic-bezier(0.2, 0, 0, 1)" });
  }, [indicator.left, indicator.width, motionEnabled]);

  useLayoutEffect(() => {
    const list = listRef.current, container = containerRef.current;
    if (!list || !container) return;
    const measure = () => {
      const nextCompact = shouldUseCompactTabs(container.clientWidth, list.offsetWidth);
      setCompact((prev) => (prev === nextCompact ? prev : nextCompact));
      if (nextCompact) return;
      const activeTab = list.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]');
      const next = activeTab ? { left: activeTab.offsetLeft, width: activeTab.offsetWidth } : { left: 0, width: 0 };
      setIndicator((prev) => (prev.left === next.left && prev.width === next.width ? prev : next));
    };
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(container); observer.observe(list);
    list.querySelectorAll('[role="tab"]').forEach((tab) => observer.observe(tab));
    return () => observer.disconnect();
  }, [activeValue, items]);

  useEffect(() => {
    const scroller = scrollerRef.current, activeTab = scroller?.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]');
    if (compact || !scroller || !activeTab || scroller.clientWidth <= 0) return;
    const tab = activeTab.getBoundingClientRect();
    const tabLeft = tab.left - scroller.getBoundingClientRect().left - scroller.clientLeft + scroller.scrollLeft;
    const left = tabScrollTarget(scroller.scrollLeft, scroller.clientWidth, scroller.scrollWidth, tabLeft, tab.width);
    if (Math.abs(left - scroller.scrollLeft) > 1) scroller.scrollTo({ left, behavior: motionEnabled ? "smooth" : "instant" });
  }, [activeValue, items.length, indicator.left, indicator.width, motionEnabled, compact]);

  const renderCompactLabel = ({ icon: Icon, label, badge }: SlidingTabItem<T>) => (
    <span className="flex min-w-0 items-center gap-2 text-left">
      {Icon && <Icon className={cn("h-3.5 w-3.5 shrink-0 text-current", iconClassName)} />}
      <span className="min-w-0 whitespace-normal [overflow-wrap:anywhere]">{label}</span>
      {badge != null && <span className={cn("inline-flex shrink-0 items-center rounded-[4px] bg-secondary px-1 py-0 font-mono text-[11px] tabular-nums text-muted-foreground", badgeClassName)}>{badge}</span>}
    </span>
  );

  return (
    <div ref={containerRef} data-responsive-tabs="true" data-compact={compact} className={cn("relative min-w-0 w-full max-w-full", className)}>
      {compact && (
        <Select value={activeValue} onValueChange={(v) => { if (v !== activeValue && items.some((i) => i.value === v && !i.disabled)) onValueChange(v as T); }}>
          <SelectTrigger aria-label={ariaLabel} className="h-auto min-h-10 w-full py-2 [&>span]:line-clamp-none"><SelectValue>{selectedItem && renderCompactLabel(selectedItem)}</SelectValue></SelectTrigger>
          <SelectContent className="max-h-[min(24rem,var(--available-height))] max-w-[calc(100vw-2rem)]">
            {items.map((item) => <SelectItem key={item.value} value={item.value} textValue={item.label} disabled={item.disabled} className="min-h-10 py-2">{renderCompactLabel(item)}</SelectItem>)}
          </SelectContent>
        </Select>
      )}
      <div ref={scrollerRef} aria-hidden={compact || undefined} inert={compact || undefined} className={cn("min-w-0 w-full max-w-full overflow-x-auto overscroll-x-contain pb-1", compact && "pointer-events-none invisible absolute inset-x-0 top-0 h-0 overflow-hidden pb-0")}>
        <TabsList ref={listRef} data-sliding-tabs="true" aria-label={ariaLabel} className={cn("relative grid h-auto gap-1 overflow-hidden rounded-[8px] border-0 bg-secondary p-1 text-muted-foreground", listClassName)} style={listStyle}>
          <span ref={indicatorRef} aria-hidden="true" className="pearl-tab-indicator pointer-events-none absolute bottom-1 top-1 rounded-[4px] bg-card shadow-[0_1px_2px_rgba(0,0,0,0.06)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.06)] transition-opacity duration-150 motion-reduce:transition-none" style={indicatorStyle} />
          {items.map(({ value, label, icon: Icon, badge, disabled }) => (
            <TabsTrigger key={value} value={value} disabled={disabled} style={{ minWidth: `${minItemWidthRem}rem` }} className={cn(TRIGGER_CLASS, triggerClassName)}>
              {Icon && <Icon className={cn("h-3.5 w-3.5 text-current", iconClassName)} />}
              <span className="whitespace-nowrap">{label}</span>
              {badge != null && <span className={cn("ml-1 inline-flex h-4 min-w-4 shrink-0 items-center justify-center rounded-[4px] bg-muted px-1 font-mono text-[10px] font-normal leading-none tabular-nums text-muted-foreground transition-colors group-aria-selected:bg-primary group-aria-selected:text-primary-foreground", badgeClassName)}>{badge}</span>}
            </TabsTrigger>
          ))}
        </TabsList>
      </div>
    </div>
  );
}
