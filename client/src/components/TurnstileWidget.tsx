import { t } from "@/i18n";
import { useEffect, useRef, useState } from "react";
import { Label } from "./ui/label";
import { SpinnerGapIcon } from "@phosphor-icons/react";

declare global {
  interface Window {
    turnstile?: {
      render: (container: HTMLElement, options: { sitekey: string; theme?: "light" | "dark" | "auto"; callback?: (token: string) => void; "expired-callback"?: () => void; "error-callback"?: (errorCode?: string) => void }) => string;
      reset: (widgetId?: string) => void; remove: (widgetId?: string) => void;
    };
  }
}

const TURNSTILE_SCRIPT_SRC = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
let turnstileScriptPromise: Promise<void> | null = null;

export function loadTurnstileScript(): Promise<void> {
  if (typeof window === "undefined" || window.turnstile) return Promise.resolve();
  if (turnstileScriptPromise) return turnstileScriptPromise;
  return (turnstileScriptPromise = new Promise<void>((resolve, reject) => {
    const existing = document.querySelector<HTMLScriptElement>(`script[src^="${TURNSTILE_SCRIPT_SRC}"]`);
    const onLoad = () => resolve(), onError = (s: HTMLScriptElement) => () => { s.remove(); turnstileScriptPromise = null; reject(new Error("Turnstile script failed to load")); };
    if (existing) { if (window.turnstile) return resolve(); existing.addEventListener("load", onLoad, { once: true }); existing.addEventListener("error", onError(existing), { once: true }); return; }
    const script = Object.assign(document.createElement("script"), { src: TURNSTILE_SCRIPT_SRC, async: true, defer: true, onload: onLoad });
    script.onerror = onError(script);
    document.head.appendChild(script);
  }));
}

export default function TurnstileWidget(props: { siteKey: string; theme?: "light" | "dark" | "auto"; disabled?: boolean; resetKey: number; onToken: (token: string) => void; onError?: (message: string) => void }) {
  const containerRef = useRef<HTMLDivElement | null>(null), widgetIdRef = useRef<string | null>(null), onTokenRef = useRef(props.onToken), onErrorRef = useRef(props.onError);
  const [loading, setLoading] = useState(true), [loadFailed, setLoadFailed] = useState(false);
  onTokenRef.current = props.onToken; onErrorRef.current = props.onError;
  useEffect(() => {
    const siteKey = props.siteKey.trim();
    if (!siteKey || !containerRef.current) return;
    let cancelled = false;
    const removeWidget = () => { if (!widgetIdRef.current || !window.turnstile) return; try { window.turnstile.remove(widgetIdRef.current); } catch {} widgetIdRef.current = null; };
    setLoading(true); setLoadFailed(false); onTokenRef.current("");
    loadTurnstileScript().then(() => {
      if (cancelled || !containerRef.current || !window.turnstile) return;
      removeWidget(); containerRef.current.replaceChildren();
      widgetIdRef.current = window.turnstile.render(containerRef.current, { sitekey: siteKey, theme: props.theme || "dark", callback: (token: string) => onTokenRef.current(token), "expired-callback": () => onTokenRef.current(""), "error-callback": (code?: string) => { onTokenRef.current(""); onErrorRef.current?.(code || "TURNSTILE_ERROR"); } });
      setLoading(false);
    }).catch(() => { if (!cancelled) { setLoading(false); setLoadFailed(true); onTokenRef.current(""); onErrorRef.current?.("TURNSTILE_LOAD_FAILED"); } });
    return () => { cancelled = true; removeWidget(); };
  }, [props.siteKey, props.theme, props.resetKey]);
  return <div className="space-y-2">
    <Label>{t("人机验证")}</Label>
    <div
      className="relative flex min-h-[84px] items-center justify-center rounded-[4px] border-0 bg-secondary/45 bg-clip-padding p-2 transition-opacity duration-150 ease-[cubic-bezier(0.2,0,0,1)] [box-shadow:var(--geist-shadow-subtle-2)] motion-reduce:transition-none"
      style={props.disabled ? { pointerEvents: "none", opacity: 0.65 } : undefined}
    >
      {loading && (
        <div role="status" aria-live="polite" className="flex items-center gap-2 text-xs text-muted-foreground">
          <SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" aria-hidden="true" />
          <span className="[text-box:trim-both_cap_alphabetic]">{t("正在加载 Cloudflare Turnstile...")}</span>
        </div>
      )}
      {loadFailed && <span className="text-xs [text-wrap:pretty] text-destructive">{t("Cloudflare Turnstile 加载失败，请刷新页面重试")}</span>}
      <div ref={containerRef} className={loading || loadFailed ? "hidden" : "flex justify-center"} />
    </div>
  </div>;
}
