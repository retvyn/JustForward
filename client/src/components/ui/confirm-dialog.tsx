import { t as translateText } from "@/i18n";
import { useCallback, useRef, useState, type ReactNode } from "react";
import { ConfirmDialogContext, type ConfirmOptions } from "./confirm-dialog-context";
export { useConfirmDialog } from "./confirm-dialog-context";
import { WarningIcon } from "@phosphor-icons/react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";

type PendingConfirm = Required<Pick<ConfirmOptions, "title" | "confirmText" | "cancelText" | "tone">> & { description: ReactNode; resolve: (confirmed: boolean) => void };
const DEFAULT_TITLE = "确认操作";

export function ConfirmDialogProvider({ children }: { children: ReactNode }) {
  const [pending, setPending] = useState<PendingConfirm | null>(null);
  const pendingRef = useRef<PendingConfirm | null>(null);
  const close = useCallback((confirmed: boolean) => {
    const current = pendingRef.current;
    pendingRef.current = null; setPending(null); current?.resolve(confirmed);
  }, []);
  const confirm = useCallback((options: ConfirmOptions) => {
    pendingRef.current?.resolve(false);
    return new Promise<boolean>((resolve) => {
      const next: PendingConfirm = {
        title: options.title || translateText(DEFAULT_TITLE), description: options.description,
        confirmText: options.confirmText || translateText("确认"), cancelText: options.cancelText || translateText("取消"),
        tone: options.tone || "default", resolve,
      };
      pendingRef.current = next; setPending(next);
    });
  }, []);
  const destructive = pending?.tone === "destructive";
  return (
    <ConfirmDialogContext.Provider value={confirm}>
      {children}
      <Dialog open={!!pending} onOpenChange={(open) => { if (!open) close(false); }}>
        <DialogContent className="max-w-md">
          <DialogHeader className="gap-3 pr-8">
            <div className={`inline-flex h-8 w-8 items-center justify-center rounded-[4px] bg-clip-padding ${destructive ? "bg-destructive/10 text-destructive [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--destructive)_25%,transparent)]" : "bg-secondary text-foreground [box-shadow:var(--geist-shadow-subtle-2)]"}`}>
              <WarningIcon className="h-4 w-4" />
            </div>
            <div className="space-y-1 text-left">
              <DialogTitle>{pending?.title || translateText(DEFAULT_TITLE)}</DialogTitle>
              <DialogDescription asChild><div className="text-[13px] leading-[1.54] text-muted-foreground">{pending?.description}</div></DialogDescription>
            </div>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => close(false)}>{pending?.cancelText || translateText("取消")}</Button>
            <Button variant={destructive ? "destructive" : "default"} onClick={() => close(true)}>{pending?.confirmText || translateText("确认")}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </ConfirmDialogContext.Provider>
  );
}
