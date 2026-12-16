import { useSyncExternalStore } from "react";
import { browserLanguage, LANGUAGE_STORAGE_KEY, parseLanguagePreference, resolveLanguage, type Language, type LanguagePreference } from "./language";

export { LANGUAGE_STORAGE_KEY, interpolate, type Language, type LanguagePreference } from "./language";

type CompiledTemplate = { parts: string[]; slots: number[] };
let englishMap: Map<string, string> | null = null;
let englishLoadPromise: Promise<Map<string, string> | null> | null = null;
const compiledTemplates = new Map<string, CompiledTemplate | null>();

function compileTemplate(text: string): CompiledTemplate | null {
  if (!text.includes("{")) return null;
  const parts: string[] = [], slots: number[] = [];
  let last = 0;
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) !== 123) continue;
    let j = i + 1;
    while (j < text.length && text.charCodeAt(j) >= 48 && text.charCodeAt(j) <= 57) j++;
    if (j > i + 1 && j < text.length && text.charCodeAt(j) === 125) {
      parts.push(text.slice(last, i)); slots.push(Number(text.slice(i + 1, j))); last = j + 1; i = j;
    }
  }
  if (!slots.length) return null;
  parts.push(text.slice(last));
  return { parts, slots };
}

export function buildCompiledDictionary(dict: Record<string, string>): Map<string, string> {
  const map = new Map<string, string>();
  for (const [k, v] of Object.entries(dict)) map.set(k, v);
  return map;
}

export function formatCompiled(text: string, values?: readonly unknown[]): string {
  if (!values || !values.length) return text;
  let tpl = compiledTemplates.get(text);
  if (tpl === undefined) {
    tpl = compileTemplate(text);
    if (compiledTemplates.size > 4096) compiledTemplates.clear();
    compiledTemplates.set(text, tpl);
  }
  if (!tpl) return text;
  let out = tpl.parts[0];
  for (let i = 0; i < tpl.slots.length; i++) {
    const idx = tpl.slots[i];
    out += (idx < values.length ? String(values[idx] ?? "") : `{${idx}}`) + tpl.parts[i + 1];
  }
  return out;
}

async function ensureEnglishDictionary(): Promise<Map<string, string> | null> {
  if (englishMap) return englishMap;
  if (!englishLoadPromise) {
    englishLoadPromise = import("./en.json")
      .then((mod) => (englishMap = buildCompiledDictionary((mod.default || mod) as Record<string, string>)))
      .catch(() => { englishLoadPromise = null; return null; });
  }
  return englishLoadPromise;
}

const getSafeStorage = (kind: "localStorage" | "sessionStorage"): Storage | undefined => {
  if (typeof window === "undefined") return undefined;
  try { return (globalThis as Record<string, unknown>)[kind] as Storage | undefined; } catch { return undefined; }
};
const readPreference = (): LanguagePreference => { try { return parseLanguagePreference(getSafeStorage("localStorage")?.getItem(LANGUAGE_STORAGE_KEY)); } catch { return "auto"; } };
const getBrowserLanguages = (): readonly string[] => (typeof window === "undefined" || typeof navigator === "undefined" ? [] : navigator.languages?.length ? navigator.languages : [navigator.language]);

let preference = readPreference(), language: Language = resolveLanguage(preference, getBrowserLanguages()), initializationVersion = 0, snapshotVersion = 0;
const languageListeners = new Set<() => void>();
const getSnapshotVersion = () => snapshotVersion;
const emitLanguageChange = () => { snapshotVersion += 1; for (const listener of languageListeners) listener(); };

export function subscribeLanguage(listener: () => void) { languageListeners.add(listener); return () => { languageListeners.delete(listener); }; }
export function useLanguage(): Language { useSyncExternalStore(subscribeLanguage, getSnapshotVersion, getSnapshotVersion); return language; }
export const getLanguage = () => language;
export const getLanguagePreference = () => preference;
export const getFormatLocale = () => (language === "en" ? "en-US" : "zh-CN");
export function t(source: string, values?: readonly unknown[]): string {
  const translated = language === "en" && englishMap ? (englishMap.get(source) ?? source) : source;
  return values && values.length > 0 ? formatCompiled(translated, values) : translated;
}

export function setLanguagePreference(next: LanguagePreference): boolean {
  try {
    const local = getSafeStorage("localStorage");
    if (next === "auto") local?.removeItem(LANGUAGE_STORAGE_KEY);
    else local?.setItem(LANGUAGE_STORAGE_KEY, next);
    getSafeStorage("sessionStorage")?.removeItem(LANGUAGE_STORAGE_KEY);
  } catch {
    try { getSafeStorage("sessionStorage")?.setItem(LANGUAGE_STORAGE_KEY, next); } catch { return false; }
  }
  preference = next;
  return true;
}

export async function initializeLanguage(panelBase = "") {
  const version = ++initializationVersion;
  try { const tmp = getSafeStorage("sessionStorage")?.getItem(LANGUAGE_STORAGE_KEY); if (tmp) preference = parseLanguagePreference(tmp); } catch {}
  let country: string | undefined;
  const browserLanguages = getBrowserLanguages();
  if (preference === "auto" && !browserLanguage(browserLanguages)) {
    try {
      const inline = !panelBase && typeof document !== "undefined" ? document.getElementById?.("justforward-locale")?.textContent : null;
      const res = inline ? null : await fetch(`${panelBase}/api/locale`, { signal: AbortSignal.timeout(1500), credentials: "omit" });
      if (inline || res?.ok) { const hint = inline ? JSON.parse(inline) : await res!.json(); if (hint && typeof hint.country === "string") country = hint.country; }
    } catch {}
  }
  if (version !== initializationVersion) return;
  const resolved: Language = resolveLanguage(preference, browserLanguages, country), hadEnglish = englishMap !== null;
  let effective: Language = resolved;
  if (resolved === "en") { const loaded = await ensureEnglishDictionary(); if (version !== initializationVersion) return; if (!loaded) effective = "zh-CN"; }
  const changed = language !== effective || (effective === "en" && !hadEnglish);
  language = effective;
  if (typeof document !== "undefined" && document.documentElement) document.documentElement.lang = language;
  if (changed) emitLanguageChange();
}
