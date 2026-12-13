import type { ReactNode } from "react";
import { createKumoToastManager, type KumoToastManagerAddOptions } from "@cloudflare/kumo/components/toast";
import { translateErrorNotificationText, translateNotificationText } from "../i18n/messages";

export const kumoToastManager = createKumoToastManager();
type KumoVariant = NonNullable<KumoToastManagerAddOptions<any>["variant"]>;
export interface ExternalToastOptions { id?: string | number; description?: ReactNode; duration?: number; dismissible?: boolean; onDismiss?: () => void; onAutoClose?: () => void; onClose?: () => void; action?: { label: ReactNode; onClick: () => void } }
type PromiseToastOptions<T> = { loading: ReactNode; success: ReactNode | ((d: T) => ReactNode); error: ReactNode | ((e: unknown) => ReactNode); description?: ReactNode; duration?: number };

const activeIds = new Set<string>();
let counter = 0;
const tx = (v: ReactNode, err = false): ReactNode => (typeof v !== "string" ? v : err ? translateErrorNotificationText(v) : translateNotificationText(v));
const toMs = (d?: number) => (d === undefined ? undefined : d === Infinity || d <= 0 ? 0 : d);
const onClose = (id?: string, o?: ExternalToastOptions) => () => { if (id) activeIds.delete(id); o?.onClose?.(); o?.onDismiss?.(); o?.onAutoClose?.(); };

function dispatch(msg: ReactNode, variant: KumoVariant, o?: ExternalToastOptions, isErr = false): string {
  const id = o?.id !== undefined ? String(o.id) : undefined, timeout = toMs(o?.duration);
  const desc = o?.description !== undefined ? tx(o.description, isErr) : undefined;
  const payload: KumoToastManagerAddOptions<any> = {
    ...(id ? { id } : {}), variant, title: tx(msg, isErr), ...(desc !== undefined ? { description: desc } : {}), ...(timeout !== undefined ? { timeout } : {}),
    ...(o?.action ? { actions: [{ children: o.action.label, onClick: o.action.onClick, size: "sm" as const, variant: "secondary" as const }] } : {}),
    onClose: onClose(id, o),
  };
  if (id && activeIds.has(id)) { kumoToastManager.update(id, payload); return id; }
  const created = String(kumoToastManager.add(payload) ?? id ?? "");
  if (created) activeIds.add(created);
  return created;
}

function toastFn(m: ReactNode, o?: ExternalToastOptions) { return dispatch(m, "default", o); }
toastFn.success = (m: ReactNode, o?: ExternalToastOptions) => dispatch(m, "success", o);
toastFn.error = (m: ReactNode, o?: ExternalToastOptions) => dispatch(m, "error", o, true);
toastFn.info = (m: ReactNode, o?: ExternalToastOptions) => dispatch(m, "info", o);
toastFn.warning = (m: ReactNode, o?: ExternalToastOptions) => dispatch(m, "warning", o);
toastFn.loading = (m: ReactNode, o?: ExternalToastOptions) => dispatch(m, "info", { duration: Infinity, ...o });
toastFn.message = (m: ReactNode, o?: ExternalToastOptions) => dispatch(m, "default", o);
toastFn.custom = (renderFn: (id: string) => ReactNode, o?: ExternalToastOptions): string => {
  const id = o?.id !== undefined ? String(o.id) : `custom-toast-${++counter}`, timeout = toMs(o?.duration);
  const payload: KumoToastManagerAddOptions<any> = { id, variant: "default", content: renderFn(id), ...(timeout !== undefined ? { timeout } : {}), onClose: onClose(id, o) };
  if (activeIds.has(id)) { kumoToastManager.update(id, payload); return id; }
  activeIds.add(id); kumoToastManager.add(payload); return id;
};
toastFn.dismiss = (id?: string | number): void => {
  if (id !== undefined) { const k = String(id); activeIds.delete(k); kumoToastManager.close(k); return; }
  activeIds.clear(); kumoToastManager.close();
};
toastFn.promise = <T,>(promise: Promise<T>, o: PromiseToastOptions<T>): Promise<T> => {
  const timeout = toMs(o.duration);
  const entry = (node: ReactNode, variant: KumoVariant, err: boolean, fixed?: number): KumoToastManagerAddOptions<any> => {
    const tr = tx(node, err), t = fixed ?? timeout;
    return { variant, title: typeof tr === "string" ? tr : undefined, content: typeof node === "string" ? undefined : node, ...(t !== undefined ? { timeout: t } : {}) };
  };
  return kumoToastManager.promise(promise, {
    loading: entry(o.loading, "info", false, 0),
    success: (d: T) => entry(typeof o.success === "function" ? o.success(d) : o.success, "success", false),
    error: (e: Error) => entry(typeof o.error === "function" ? o.error(e) : o.error, "error", true),
  }) as Promise<T>;
};
export const toast = toastFn;
