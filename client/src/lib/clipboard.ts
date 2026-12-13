export async function copyTextToClipboard(text: string): Promise<boolean> {
  if (!text) return false;
  if (typeof navigator !== "undefined" && typeof window !== "undefined" && navigator.clipboard?.writeText && window.isSecureContext) {
    try { await navigator.clipboard.writeText(text); return true; } catch (e) { console.warn("[Clipboard] navigator.clipboard failed, falling back:", e); }
  }
  if (typeof document === "undefined") return false;
  let textarea: HTMLTextAreaElement | null = null, prevFocus: HTMLElement | null = null;
  try {
    const host = (document.querySelector('[role="dialog"][data-state="open"]') as HTMLElement | null) || document.body;
    if (!host) return false;
    const active = document.activeElement;
    prevFocus = active && typeof (active as HTMLElement).focus === "function" ? (active as HTMLElement) : null;
    textarea = document.createElement("textarea");
    textarea.value = text; textarea.setAttribute("readonly", "");
    Object.assign(textarea.style, { position: "fixed", left: "0", top: "0", width: "1px", height: "1px", opacity: "0", pointerEvents: "none", zIndex: "2147483647" });
    host.appendChild(textarea); textarea.focus(); textarea.select(); textarea.setSelectionRange(0, text.length);
    return document.execCommand("copy") === true;
  } catch (e) { console.warn("[Clipboard] execCommand fallback failed:", e); return false; }
  finally {
    textarea?.remove();
    if (prevFocus && (!("isConnected" in prevFocus) || prevFocus.isConnected)) { try { prevFocus.focus({ preventScroll: true }); } catch { prevFocus.focus(); } }
  }
}
