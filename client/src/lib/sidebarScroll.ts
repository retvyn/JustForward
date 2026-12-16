// Page-owned dashboard shells remount on navigation. Keep only scroll offsets,
// scoped by account and sidebar mode, for the lifetime of the current app.
export function createSidebarScrollMemory() {
  const offsets = new Map<string, number>();

  return (content: Pick<HTMLElement, "scrollTop">, key: string) => {
    const target = offsets.get(key) ?? 0;
    let restoring = true;
    const save = () => {
      // An asynchronously populated menu may temporarily clamp scrollTop.
      // Don't replace the remembered offset with that incomplete position.
      if (!restoring) {
        if (offsets.has(key)) offsets.delete(key);
        offsets.set(key, content.scrollTop);
        while (offsets.size > 64) {
          const oldest = offsets.keys().next().value;
          if (oldest === undefined) break;
          offsets.delete(oldest);
        }
      }
    };
    return {
      restore() {
        if (!restoring) return;
        content.scrollTop = target;
        restoring = Math.abs(content.scrollTop - target) > 1;
      },
      save,
      interrupt() {
        // A user's new scrolling intent takes precedence over pending restore.
        restoring = false;
        save();
      },
    };
  };
}

export const rememberSidebarScroll = createSidebarScrollMemory();
