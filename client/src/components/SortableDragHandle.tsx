import { t as translateText } from "@/i18n";
import { closestCenter, DndContext, KeyboardSensor, MeasuringStrategy, PointerSensor, pointerWithin, useSensor, useSensors, type CollisionDetection, type DragEndEvent, type DragOverEvent, type DragStartEvent, type Modifier, type UniqueIdentifier } from "@dnd-kit/core";
import { arrayMove, rectSortingStrategy, SortableContext, sortableKeyboardCoordinates, useSortable, verticalListSortingStrategy, type SortingStrategy } from "@dnd-kit/sortable";
import { CSS } from "@dnd-kit/utilities";
import { DotsSixVerticalIcon } from "@phosphor-icons/react";
import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties, type HTMLAttributes, type ReactNode, type Ref } from "react";
import { cn } from "@/lib/utils";

export type SortableId = string | number;
type SortableHandleProps = HTMLAttributes<HTMLElement> & { disabled?: boolean; ref?: Ref<HTMLElement> };
const sortableMeasuring = { droppable: { strategy: MeasuringStrategy.Always } };
const sortableKey = (id: SortableId | UniqueIdentifier | null | undefined) => (id === null || id === undefined ? "" : String(id));

function useStableSortableIds(ids: Array<SortableId | UniqueIdentifier | null | undefined>) {
  const ref = useRef<string[]>([]), next = ids.map(sortableKey).filter(Boolean), prev = ref.current;
  return prev.length === next.length && prev.every((id, i) => id === next[i]) ? prev : (ref.current = next);
}

export function useOptimisticSortableOrder<T>({ items, getId }: { items: T[]; getId: (item: T) => SortableId }) {
  const [order, setOrder] = useState<string[] | null>(null), requestIdRef = useRef(0);
  const orderedItems = useMemo(() => {
    if (!order) return items;
    const byId = new Map<string, T>();
    for (const item of items) { const key = sortableKey(getId(item)); if (!key || byId.has(key)) return items; byId.set(key, item); }
    return order.length !== byId.size || order.some((k) => !byId.has(k)) ? items : order.map((k) => byId.get(k) as T);
  }, [getId, items, order]);
  const begin = useCallback((nextItems: T[]) => { requestIdRef.current += 1; setOrder(nextItems.map((i) => sortableKey(getId(i)))); return requestIdRef.current; }, [getId]);
  const release = useCallback((id: number) => { if (requestIdRef.current === id) setOrder(null); }, []);
  const resync = useCallback((id: number, refresh: () => Promise<unknown> | unknown) => { void (async () => { try { await refresh(); await new Promise<void>((r) => globalThis.setTimeout(r, 0)); } catch {} finally { release(id); } })(); }, [release]);
  return { begin, items: orderedItems, release, resync };
}

export function useSortableReorder<T>({ items, getId, onReorder, disabled = false }: { items: T[]; getId: (item: T) => SortableId; onReorder: (items: T[]) => void; disabled?: boolean }) {
  const [activeId, setActiveId] = useState<SortableId | null>(null), [overId, setOverId] = useState<SortableId | null>(null), itemsRef = useRef(items);
  useEffect(() => { itemsRef.current = items; }, [items]);
  const ids = useStableSortableIds(items.map((item) => getId(item)));
  const sensors = useSensors(useSensor(PointerSensor, { activationConstraint: { distance: 4 } }), useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates }));
  const clear = useCallback(() => { setActiveId(null); setOverId(null); }, []);
  useEffect(() => { if (disabled && activeId) clear(); }, [activeId, clear, disabled]);
  const handleDragStart = useCallback((e: DragStartEvent) => { const key = sortableKey(e.active.id); itemsRef.current = items; setActiveId(key); setOverId(key); }, [items]);
  const handleDragOver = useCallback((e: DragOverEvent) => setOverId(sortableKey(e.over?.id)), []);
  const handleDragEnd = useCallback((e: DragEndEvent) => {
    const activeKey = sortableKey(e.active.id), overKey = sortableKey(e.over?.id), current = itemsRef.current;
    clear();
    if (disabled || !activeKey || !overKey || activeKey === overKey) return;
    const oldIndex = current.findIndex((i) => sortableKey(getId(i)) === activeKey), newIndex = current.findIndex((i) => sortableKey(getId(i)) === overKey);
    if (oldIndex >= 0 && newIndex >= 0 && oldIndex !== newIndex) onReorder(arrayMove(current, oldIndex, newIndex));
  }, [clear, disabled, getId, onReorder]);
  const getItemState = useCallback((item: T) => { const key = sortableKey(getId(item)); return { isDragging: key === sortableKey(activeId), isDropTarget: !!activeId && key === sortableKey(overId) && key !== sortableKey(activeId) }; }, [activeId, getId, overId]);
  return { activeId, disabled, handleDragCancel: clear, handleDragEnd, handleDragOver, handleDragStart, ids, sensors, getItemState };
}

const restrictToVerticalAxis: Modifier = ({ transform }) => ({ ...transform, x: 0 });
const restrictToContainerBounds: Modifier = ({ activeNodeRect, containerNodeRect, transform, windowRect }) => {
  const b = containerNodeRect || windowRect;
  if (!activeNodeRect || !b) return transform;
  const minX = b.left - activeNodeRect.left, maxX = b.right - activeNodeRect.right, minY = b.top - activeNodeRect.top, maxY = b.bottom - activeNodeRect.bottom;
  return minX > maxX || minY > maxY ? { ...transform, x: 0, y: 0 } : { ...transform, x: Math.min(Math.max(transform.x, minX), maxX), y: Math.min(Math.max(transform.y, minY), maxY) };
};
const sortableBoundedModifiers: Modifier[] = [restrictToContainerBounds], sortableListModifiers: Modifier[] = [restrictToVerticalAxis, restrictToContainerBounds];

export function SortableReorderContext<T>({ sortable, children, ids, strategy = "rect", restrictToList = false }: {
  sortable: ReturnType<typeof useSortableReorder<T>>; children: ReactNode; ids?: SortableId[]; strategy?: "rect" | "vertical" | SortingStrategy; restrictToList?: boolean;
}) {
  const sortingStrategy = strategy === "rect" ? rectSortingStrategy : strategy === "vertical" ? verticalListSortingStrategy : strategy;
  const collisionDetection: CollisionDetection = useCallback((args) => { const hits = pointerWithin(args); return hits.length > 0 ? hits : closestCenter(args); }, []);
  const stableIds = useStableSortableIds(ids ?? []);
  return <DndContext sensors={sortable.sensors} collisionDetection={collisionDetection} modifiers={restrictToList ? sortableListModifiers : sortableBoundedModifiers} measuring={sortableMeasuring} autoScroll={false} onDragStart={sortable.handleDragStart} onDragOver={sortable.handleDragOver} onDragEnd={sortable.handleDragEnd} onDragCancel={sortable.handleDragCancel}><SortableContext items={ids ? stableIds : sortable.ids} strategy={sortingStrategy}>{children}</SortableContext></DndContext>;
}

export function SortableItem({ id, disabled, itemKind = "block", children }: {
  id: SortableId; disabled?: boolean; itemKind?: "block" | "row";
  children: (state: { itemProps: HTMLAttributes<HTMLElement> & { ref: Ref<any>; style: CSSProperties }; handleProps: SortableHandleProps; isDragging: boolean; isDropTarget: boolean }) => ReactNode;
}) {
  const { attributes, isDragging, isOver, listeners, setActivatorNodeRef, setNodeRef, transform, transition } = useSortable({ id: sortableKey(id), disabled });
  const moving = !!transform && (transform.x !== 0 || transform.y !== 0);
  const style: CSSProperties = { transform: moving ? CSS.Translate.toString(transform) : undefined, transition: isDragging ? "none" : transition, zIndex: isDragging ? 20 : undefined, position: isDragging ? "relative" : undefined, display: itemKind === "row" ? "table-row" : undefined, willChange: isDragging || moving ? "transform" : undefined };
  return <>{children({ itemProps: { ref: setNodeRef as Ref<any>, style }, handleProps: { ...attributes, ...listeners, ref: setActivatorNodeRef as Ref<HTMLElement>, disabled, style: { touchAction: "none" } }, isDragging, isDropTarget: isOver && !isDragging })}</>;
}

export function SortableDragHandle({ dragHandleProps, visible, busy, className }: { dragHandleProps: SortableHandleProps; visible?: boolean; busy?: boolean; className?: string }) {
  const { ref, disabled, style, ...props } = dragHandleProps, unavailable = !!disabled && !busy;
  return <button ref={ref as Ref<HTMLButtonElement>} type="button" aria-label={translateText("拖动排序")} disabled={disabled} style={style} {...props} title={busy ? translateText("正在保存排序") : disabled ? translateText("至少需要两个项目才能排序") : translateText("拖动排序")} className={cn("inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-[4px] text-muted-foreground transition-[opacity,transform,background-color,color] duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none [@media(pointer:coarse)]:h-11 [@media(pointer:coarse)]:w-11 opacity-40 hover:opacity-100 focus-visible:opacity-100 sm:opacity-0 sm:group-hover/sortable:opacity-100", visible && "pointer-events-auto opacity-100", unavailable ? "pointer-events-none cursor-default opacity-0" : "cursor-grab hover:bg-muted/70 hover:text-foreground active:scale-[0.98] active:cursor-grabbing", busy && "cursor-progress", className)} onClick={(e) => { e.preventDefault(); e.stopPropagation(); }}><DotsSixVerticalIcon className="h-4 w-4" /></button>;
}
