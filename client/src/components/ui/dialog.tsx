import * as React from "react"
import { Dialog as DialogPrimitive } from "@cloudflare/kumo/primitives/dialog"
import { XIcon } from "@phosphor-icons/react"
import { cn } from "@/lib/utils"
import { t } from "@/i18n"
import { asChildSlot, mergeRefs, portalSlot, slot } from "./overlay-root"

const LOCK_RELEASE_DELAY_MS = 360, MOTION_LOCK_RELEASE_DELAY_MS = 520
type DialogProps = Omit<React.ComponentProps<typeof DialogPrimitive.Root>, "onOpenChange"> & { onOpenChange?: (open: boolean) => void }
type DialogContentProps = React.ComponentProps<typeof DialogPrimitive.Popup>
type TimerRef = React.MutableRefObject<number | null>

let sharedMotionUnlockTimer: number | null = null
const clearSharedMotionTimer = () => { if (sharedMotionUnlockTimer !== null && typeof window !== "undefined") { window.clearTimeout(sharedMotionUnlockTimer); sharedMotionUnlockTimer = null } }
const clearTimer = (ref: TimerRef) => { if (ref.current !== null && typeof window !== "undefined") { window.clearTimeout(ref.current); ref.current = null } }
function scheduleMotionUnlock() {
  if (typeof document === "undefined" || typeof window === "undefined") return
  document.body.dataset.dialogMotionLockUntil = String(Date.now() + MOTION_LOCK_RELEASE_DELAY_MS)
  clearSharedMotionTimer()
  sharedMotionUnlockTimer = window.setTimeout(() => {
    sharedMotionUnlockTimer = null
    if (Date.now() >= Number(document.body.dataset.dialogMotionLockUntil || "0") && !document.body.dataset.dialogScrollLock) {
      delete document.body.dataset.dialogMotionLock; delete document.body.dataset.dialogMotionLockUntil
    }
  }, MOTION_LOCK_RELEASE_DELAY_MS)
}
function releaseLock(lockRef: React.MutableRefObject<boolean>) {
  if (!lockRef.current || typeof document === "undefined") return
  const next = Number(document.body.dataset.dialogScrollLock || "1") - 1
  if (next > 0) document.body.dataset.dialogScrollLock = String(next)
  else { delete document.body.dataset.dialogScrollLock; scheduleMotionUnlock() }
  lockRef.current = false
}

export function Dialog({ open, defaultOpen, onOpenChange, modal = true, ...props }: DialogProps) {
  const [internalOpen, setInternalOpen] = React.useState(Boolean(defaultOpen)), isOpen = open ?? internalOpen
  const lockRef = React.useRef(false), releaseTimerRef = React.useRef<number | null>(null)
  const handleOpenChange = React.useCallback((next: boolean) => { setInternalOpen(next); onOpenChange?.(next) }, [onOpenChange])
  React.useLayoutEffect(() => {
    if (!modal || typeof document === "undefined") return
    if (isOpen) {
      clearSharedMotionTimer(); clearTimer(releaseTimerRef)
      document.body.dataset.dialogMotionLock = "true"
      document.body.dataset.dialogMotionLockUntil = String(Date.now() + MOTION_LOCK_RELEASE_DELAY_MS)
      if (!lockRef.current) { document.body.dataset.dialogScrollLock = String(Number(document.body.dataset.dialogScrollLock || "0") + 1); lockRef.current = true }
      return
    }
    if (lockRef.current && releaseTimerRef.current === null) {
      releaseTimerRef.current = window.setTimeout(() => { releaseTimerRef.current = null; releaseLock(lockRef) }, LOCK_RELEASE_DELAY_MS)
    }
  }, [isOpen, modal])
  React.useLayoutEffect(() => () => { clearTimer(releaseTimerRef); releaseLock(lockRef) }, [])
  return <DialogPrimitive.Root open={open} defaultOpen={defaultOpen} onOpenChange={handleOpenChange} modal={modal} {...props} />
}

export function bindDialogFocusRetention(panel: HTMLElement): () => void {
  if (typeof MutationObserver === "undefined") return () => {}
  let hadFocusInside = panel.contains(document.activeElement)
  const restore = () => {
    if (!hadFocusInside || !panel.isConnected || panel.hidden || panel.hasAttribute("data-ending-style")) return
    if (document.activeElement === null || document.activeElement === document.body) panel.focus({ preventScroll: true })
  }
  const onFocusIn = () => { hadFocusInside = true }
  const onFocusOut = (e: FocusEvent) => { if (e.relatedTarget instanceof Node && !panel.contains(e.relatedTarget)) hadFocusInside = false }
  const observer = new MutationObserver(() => queueMicrotask(restore))
  panel.addEventListener("focusin", onFocusIn); panel.addEventListener("focusout", onFocusOut)
  observer.observe(panel, { subtree: true, childList: true, attributes: true, attributeFilter: ["disabled", "inert"] })
  return () => { observer.disconnect(); panel.removeEventListener("focusin", onFocusIn); panel.removeEventListener("focusout", onFocusOut) }
}

export const DialogTrigger = asChildSlot(DialogPrimitive.Trigger)
export const DialogPortal = portalSlot(DialogPrimitive.Portal)
export const DialogClose = asChildSlot(DialogPrimitive.Close)
export const DialogOverlay = slot(DialogPrimitive.Backdrop, "dialog-overlay fixed inset-0 z-50 overflow-hidden")

function DialogPanel({ className, children, onScroll, ref, ...props }: DialogContentProps) {
  const closeButtonRef = React.useRef<HTMLButtonElement>(null), panelRef = React.useRef<HTMLDivElement | null>(null)
  const setRefs = React.useMemo(() => mergeRefs(panelRef, ref), [ref])
  React.useEffect(() => (panelRef.current ? bindDialogFocusRetention(panelRef.current) : undefined), [])
  return (
    <div className="dialog-positioner pointer-events-none fixed inset-0 z-50 flex flex-col items-center justify-center p-3 sm:p-6">
      <DialogPrimitive.Popup
        data-theme-part="dialog"
        data-slot="dialog-content"
        ref={setRefs}
        data-justforward-dialog-content=""
        {...props}
        className={cn(
          "dialog-panel pointer-events-auto grid min-h-0 grid-cols-1 relative auto-rows-max max-h-[min(92svh,calc(100svh-1.5rem))] w-[calc(100vw-1.5rem)] max-w-lg gap-4 overflow-x-hidden overflow-y-auto overscroll-contain rounded-[12px] border-0 bg-popover bg-clip-padding p-4 text-sm text-popover-foreground [box-shadow:var(--geist-shadow-elevated)] sm:max-h-[min(92svh,calc(100svh-3rem))] sm:w-full sm:p-6",
          className,
        )}
        onScroll={(event) => { closeButtonRef.current?.style.setProperty("--justforward-dialog-scroll-top", `${event.currentTarget.scrollTop}px`); onScroll?.(event) }}
      >
        {children}
        <DialogPrimitive.Close
          ref={closeButtonRef}
          data-slot="dialog-close"
          data-icon-button="true"
          className="pearl-button absolute right-2 top-[calc(0.5rem+var(--justforward-dialog-scroll-top,0px))] z-10 inline-flex h-8 w-8 items-center justify-center rounded-[4px] bg-popover text-muted-foreground hover:bg-muted hover:text-foreground focus-visible:bg-muted focus-visible:text-foreground focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/30"
        >
          <XIcon className="h-3.5 w-3.5" /><span className="sr-only">{t("关闭")}</span>
        </DialogPrimitive.Close>
      </DialogPrimitive.Popup>
    </div>
  )
}

export const DialogContent = (props: DialogContentProps) => <DialogPortal><DialogOverlay /><DialogPanel {...props} /></DialogPortal>
export const DialogHeader = slot("div", "min-w-0 shrink-0 flex flex-col space-y-1 text-left", { "data-slot": "dialog-header" })
export const DialogFooter = slot("div", "responsive-actions shrink-0 flex flex-col-reverse gap-2 pt-2 sm:flex-row sm:flex-wrap sm:justify-end", { "data-slot": "dialog-footer", "data-hit-gap-row": "md" })
export const DialogTitle = slot(DialogPrimitive.Title, "min-w-0 break-words pr-8 font-heading text-[17px] font-[450] leading-snug tracking-[-0.03em] text-foreground", { "data-slot": "dialog-title" })
export const DialogDescription = asChildSlot(DialogPrimitive.Description, "min-w-0 pr-8 text-[13px] leading-[1.54] [overflow-wrap:anywhere] text-muted-foreground", { "data-slot": "dialog-description" })
