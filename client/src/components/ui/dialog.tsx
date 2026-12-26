import * as React from "react"
import { Dialog as DialogPrimitive } from "@cloudflare/kumo/primitives/dialog"
import { XIcon } from "@phosphor-icons/react"
import { cn } from "@/lib/utils"
import { t } from "@/i18n"
import { asChildSlot, portalSlot, slot } from "./overlay-root"

const adjustScrollLock = (delta: number) => {
  if (typeof document === "undefined") return
  const next = Number(document.body.dataset.dialogScrollLock || "0") + delta
  if (next > 0) document.body.dataset.dialogScrollLock = String(next)
  else delete document.body.dataset.dialogScrollLock
}

export function Dialog({ open, defaultOpen, onOpenChange, modal = true, ...props }: Omit<React.ComponentProps<typeof DialogPrimitive.Root>, "onOpenChange"> & { onOpenChange?: (open: boolean) => void }) {
  const [internalOpen, setInternalOpen] = React.useState(Boolean(defaultOpen)), isOpen = open ?? internalOpen, lockedRef = React.useRef(false)
  const handleOpenChange = React.useCallback((next: boolean) => { setInternalOpen(next); onOpenChange?.(next) }, [onOpenChange])
  React.useLayoutEffect(() => {
    if (!modal) return
    if (isOpen && !lockedRef.current) { adjustScrollLock(1); lockedRef.current = true }
    else if (!isOpen && lockedRef.current) { adjustScrollLock(-1); lockedRef.current = false }
  }, [isOpen, modal])
  React.useLayoutEffect(() => () => { if (lockedRef.current) { adjustScrollLock(-1); lockedRef.current = false } }, [])
  return <DialogPrimitive.Root open={open} defaultOpen={defaultOpen} onOpenChange={handleOpenChange} modal={modal} {...props} />
}

export const DialogTrigger = asChildSlot(DialogPrimitive.Trigger)
export const DialogClose = asChildSlot(DialogPrimitive.Close)
const DialogPortal = portalSlot(DialogPrimitive.Portal)
const DialogOverlay = slot(DialogPrimitive.Backdrop, "dialog-overlay fixed inset-0 z-50 overflow-hidden")

export function DialogContent({ className, children, onScroll, ...props }: React.ComponentProps<typeof DialogPrimitive.Popup>) {
  const closeRef = React.useRef<HTMLButtonElement>(null)
  return (
    <DialogPortal><DialogOverlay />
      <div className="dialog-positioner pointer-events-none fixed inset-0 z-50 flex flex-col items-center justify-center p-3 sm:p-6">
        <DialogPrimitive.Popup data-theme-part="dialog" data-slot="dialog-content" data-justforward-dialog-content="" {...props} className={cn("dialog-panel pointer-events-auto grid min-h-0 grid-cols-1 relative auto-rows-max max-h-[min(92svh,calc(100svh-1.5rem))] w-[calc(100vw-1.5rem)] max-w-lg gap-4 overflow-x-hidden overflow-y-auto overscroll-contain rounded-[12px] border-0 bg-popover bg-clip-padding p-4 text-sm text-popover-foreground [box-shadow:var(--geist-shadow-elevated)] sm:max-h-[min(92svh,calc(100svh-3rem))] sm:w-full sm:p-6", className)} onScroll={(e) => { closeRef.current?.style.setProperty("--justforward-dialog-scroll-top", `${e.currentTarget.scrollTop}px`); onScroll?.(e) }}>
          {children}
          <DialogPrimitive.Close ref={closeRef} data-slot="dialog-close" data-icon-button="true" className="pearl-button absolute right-2 top-[calc(0.5rem+var(--justforward-dialog-scroll-top,0px))] z-10 inline-flex h-8 w-8 items-center justify-center rounded-[4px] bg-popover text-muted-foreground hover:bg-muted hover:text-foreground focus-visible:bg-muted focus-visible:text-foreground focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/30"><XIcon className="h-3.5 w-3.5" /><span className="sr-only">{t("关闭")}</span></DialogPrimitive.Close>
        </DialogPrimitive.Popup>
      </div>
    </DialogPortal>
  )
}
export const DialogHeader = slot("div", "min-w-0 shrink-0 flex flex-col space-y-1 text-left", { "data-slot": "dialog-header" })
export const DialogFooter = slot("div", "responsive-actions shrink-0 flex flex-col-reverse gap-2 pt-2 sm:flex-row sm:flex-wrap sm:justify-end", { "data-slot": "dialog-footer", "data-hit-gap-row": "md" })
export const DialogTitle = slot(DialogPrimitive.Title, "min-w-0 break-words pr-8 font-heading text-[17px] font-[450] leading-snug tracking-[-0.03em] text-foreground", { "data-slot": "dialog-title" })
export const DialogDescription = asChildSlot(DialogPrimitive.Description, "min-w-0 pr-8 text-[13px] leading-[1.54] [overflow-wrap:anywhere] text-muted-foreground", { "data-slot": "dialog-description" })
