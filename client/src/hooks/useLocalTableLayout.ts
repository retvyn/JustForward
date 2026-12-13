import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { TableColumn } from "@shared/tableLayout";

export type LocalTableWidths<Id extends string = string> = Partial<Record<Id, number>>;

function readStored<Id extends string>(key: string, defs: readonly TableColumn<Id>[]): LocalTableWidths<Id> {
  if (typeof window === "undefined") return {};
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw || raw.length > 16_384) return {};
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    const out: LocalTableWidths<Id> = {};
    for (const c of defs) {
      const v = (parsed as Record<string, unknown>)[c.id];
      if (typeof v === "number" && Number.isFinite(v)) out[c.id] = Math.max(c.min, Math.min(c.max, Math.round(v)));
    }
    return out;
  } catch { return {}; }
}
const writeStored = (key: string, w: Record<string, number | undefined>) => {
  if (typeof window === "undefined") return;
  try { if (!Object.keys(w).length) window.localStorage.removeItem(key); else window.localStorage.setItem(key, JSON.stringify(w)); } catch {}
};

export function useLocalTableLayout<Id extends string>(storageKey: string, definitions: readonly TableColumn<Id>[]) {
  const loadedRef = useRef(storageKey);
  const [widths, setWidths] = useState<LocalTableWidths<Id>>(() => readStored(storageKey, definitions));
  useEffect(() => { if (loadedRef.current !== storageKey) { loadedRef.current = storageKey; setWidths(readStored(storageKey, definitions)); } }, [storageKey, definitions]);
  const defById = useMemo(() => new Map(definitions.map((d) => [d.id, d])), [definitions]);
  const setColumnWidth = useCallback((id: Id, width: number) => {
    const c = defById.get(id); if (!c || !Number.isFinite(width)) return;
    const clamped = Math.max(c.min, Math.min(c.max, Math.round(width)));
    setWidths((p) => { if (p[id] === clamped) return p; const n = { ...p, [id]: clamped }; writeStored(storageKey, n); return n; });
  }, [storageKey, defById]);
  const resetColumnWidth = useCallback((id: Id) => {
    setWidths((p) => { if (p[id] === undefined) return p; const n = { ...p }; delete n[id]; writeStored(storageKey, n); return n; });
  }, [storageKey]);
  const reset = useCallback(() => { setWidths((p) => { if (!Object.keys(p).length) return p; writeStored(storageKey, {}); return {}; }); }, [storageKey]);
  const columns = useMemo<TableColumn<Id>[]>(() => definitions.map((c) => (widths[c.id] !== undefined ? { ...c, width: widths[c.id]! } : { ...c })), [definitions, widths]);
  return { widths, columns, setColumnWidth, resetColumnWidth, reset };
}
