import { createContext, useContext, type ReactNode } from "react";

export type ConfirmOptions = { title?: string; description: ReactNode; confirmText?: string; cancelText?: string; tone?: "default" | "destructive" };
export const ConfirmDialogContext = createContext<((options: ConfirmOptions) => Promise<boolean>) | null>(null);

export function useConfirmDialog() {
  const confirm = useContext(ConfirmDialogContext);
  if (!confirm) throw new Error("useConfirmDialog must be used within ConfirmDialogProvider");
  return confirm;
}
