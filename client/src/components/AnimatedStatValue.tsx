import { createContext, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState, type ElementType } from "react";
import { cn } from "@/lib/utils";
import { useLanguage, type Language } from "@/i18n";
import { useMotionEnabled } from "./MotionPolicy";

const CACHE_PREFIX = "justforward.stat.";
export const StatValuePersistenceContext = createContext(true);
type AnimatedStatValueProps = { value: string | number | null | undefined; loading?: boolean; cacheKey?: string; fallbackCacheKeys?: string[]; mirrorCacheKeys?: string[]; fallbackValue?: string | number | null; as?: ElementType; className?: string; title?: string };
const textValue = (v: string | number | null | undefined) => (v === null || v === undefined || v === "" ? "0" : String(v));

function readCachedValue(cacheKey: string | undefined, fallbackCacheKeys: string[] = [], language: Language) {
  if (typeof window === "undefined") return null;
  try { for (const key of [cacheKey, ...fallbackCacheKeys].filter((k): k is string => !!k)) { const c = window.localStorage.getItem(`${CACHE_PREFIX}${language}.${key}`); if (c !== null && c !== "") return c; } } catch {}
  return null;
}

function writeCachedValue(cacheKey: string | undefined, value: string, mirrorCacheKeys: string[] = [], language: Language) {
  if (typeof window === "undefined") return;
  try { [cacheKey, ...mirrorCacheKeys].filter((k): k is string => !!k).forEach((k) => window.localStorage.setItem(`${CACHE_PREFIX}${language}.${k}`, value)); } catch {}
}

export default function AnimatedStatValue({ value, loading = false, cacheKey, fallbackCacheKeys = [], mirrorCacheKeys = [], fallbackValue, as: Component = "span", className, title }: AnimatedStatValueProps) {
  const persist = useContext(StatValuePersistenceContext), language = useLanguage(), motionEnabled = useMotionEnabled();
  if (!persist) { cacheKey = undefined; fallbackCacheKeys = []; mirrorCacheKeys = []; }
  const nextValue = textValue(value), fallback = useMemo(() => textValue(fallbackValue ?? value), [fallbackValue, value]);
  const fallbackSig = fallbackCacheKeys.join("\u0000"), mirrorSig = mirrorCacheKeys.join("\u0000"), currentKey = cacheKey ? `${language}.${cacheKey}` : "";
  const [cachedState, setCachedState] = useState(() => { const c = readCachedValue(cacheKey, fallbackCacheKeys, language); return { key: currentKey, value: c ?? fallback, hasCachedValue: c !== null }; });
  const lastResolvedRef = useRef({ key: currentKey, value: cachedState.hasCachedValue ? cachedState.value : "" });

  useEffect(() => { const c = readCachedValue(cacheKey, fallbackCacheKeys, language); setCachedState({ key: currentKey, value: c ?? fallback, hasCachedValue: c !== null }); }, [cacheKey, currentKey, fallback, fallbackSig, language]);
  useEffect(() => {
    if (loading) return;
    lastResolvedRef.current = { key: currentKey, value: nextValue };
    setCachedState({ key: currentKey, value: nextValue, hasCachedValue: true });
    writeCachedValue(cacheKey, nextValue, mirrorCacheKeys, language);
  }, [cacheKey, currentKey, language, loading, mirrorSig, nextValue]);

  const cachedValue = cachedState.key === currentKey ? cachedState.value : readCachedValue(cacheKey, fallbackCacheKeys, language) ?? "";
  const hasCached = cachedState.key === currentKey ? cachedState.hasCachedValue : cachedValue !== "";
  const displayValue = loading ? (hasCached ? cachedValue : lastResolvedRef.current.key === currentKey ? lastResolvedRef.current.value : "") : nextValue;
  const isLoadingPlaceholder = loading && !displayValue;
  const prevDisplayRef = useRef(displayValue), [anim, setAnim] = useState({ key: 0, changed: false });

  useLayoutEffect(() => {
    if (!motionEnabled || loading) { prevDisplayRef.current = displayValue; setAnim((s) => (s.changed ? { ...s, changed: false } : s)); return; }
    if (prevDisplayRef.current === displayValue) return;
    prevDisplayRef.current = displayValue;
    setAnim((s) => ({ key: s.key + 1, changed: true }));
  }, [displayValue, loading, motionEnabled]);

  return <Component className={cn("justforward-stat-value", className)} title={title} data-loading={loading ? "true" : "false"} data-empty={isLoadingPlaceholder ? "true" : "false"} data-changing={motionEnabled && anim.changed ? "true" : "false"}>
    <span key={anim.key} className="justforward-stat-value-inner" onAnimationEnd={() => setAnim((s) => (s.changed ? { ...s, changed: false } : s))}>{isLoadingPlaceholder ? fallback : displayValue}</span>
  </Component>;
}
