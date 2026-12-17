import * as React from "react"
import { cn } from "@/lib/utils"

const OVERLAY_ROOT_ID = "justforward-overlay-root"
const getOverlayRoot = () => (typeof document === "undefined" ? null : document.getElementById(OVERLAY_ROOT_ID) as HTMLElement | null)
export function ensureOverlayRoot() {
  if (typeof document === "undefined") return null
  const existing = getOverlayRoot()
  if (existing) return existing
  const root = document.createElement("div")
  root.id = OVERLAY_ROOT_ID
  root.setAttribute("data-justforward-overlay-root", "")
  return document.body.appendChild(root)
}
export function useOverlayContainer() {
  const [container, setContainer] = React.useState<HTMLElement | null>(getOverlayRoot)
  React.useLayoutEffect(() => { setContainer(ensureOverlayRoot()) }, [])
  return container ?? undefined
}
export const mergeRefs = <T,>(...refs: Array<React.Ref<T> | undefined>) => (node: T | null) => {
  for (const ref of refs) if (typeof ref === "function") ref(node); else if (ref) (ref as React.MutableRefObject<T | null>).current = node
}
export function cloneAsChild(children: React.ReactNode, className: string, ref: React.Ref<any> | undefined, props: Record<string, unknown>, attrs: Record<string, unknown>) {
  const child = children as React.ReactElement<any>
  return React.cloneElement(child, { ...props, ...child.props, ...attrs, ref: mergeRefs(ref, (child as any).ref), className: cn(className, child.props?.className) })
}
export type AsChildProps<T> = T & { asChild?: boolean }
export const slot = <E extends React.ElementType, P = React.ComponentProps<E>>(Comp: E, base: string, extra?: Record<string, unknown>): React.FC<P> =>
  ({ className, ...props }: any) => React.createElement(Comp, { ...extra, ...props, className: typeof className === "function" ? (s: unknown) => cn(base, className(s)) : cn(base, className) })
export const asChildSlot = <E extends React.ElementType>(Comp: E, base?: string, extra?: Record<string, unknown>): React.FC<AsChildProps<React.ComponentProps<E>>> =>
  ({ asChild, children, render, className, ...props }: any) => {
    const p = base ? { ...extra, ...props, className: cn(base, className) } : { ...extra, ...props, ...(className !== undefined && { className }) }
    return asChild && React.isValidElement(children) ? React.createElement(Comp, { ...p, render: children }) : React.createElement(Comp, { ...p, render }, children)
  }
export const portalSlot = <E extends React.ElementType>(Comp: E): React.FC<React.ComponentProps<E>> =>
  ({ container, ...props }: any) => { const fallback = useOverlayContainer(); return React.createElement(Comp, { ...props, container: container ?? fallback }) }
