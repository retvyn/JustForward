import { trpc } from "@/lib/trpc";
import { useEffect, useLayoutEffect } from "react";
import { applySiteFavicon } from "@/lib/siteFavicon";
import { saveSiteBranding } from "@/lib/siteBranding";

export default function PersonalizationLayer() {
  const { data } = trpc.system.publicInfo.useQuery(undefined, { refetchOnWindowFocus: false, retry: false, staleTime: 5 * 60_000, refetchInterval: false });
  const siteTitle = (data as any)?.siteTitle || (data as any)?.siteName || "";
  const siteLogoDataUrl = (data as any)?.siteLogoDataUrl || "";
  useEffect(() => { if (data) document.title = saveSiteBranding({ siteTitle, siteLogoDataUrl }).siteTitle; }, [siteTitle, siteLogoDataUrl, !!data]);
  useLayoutEffect(() => {
    if (!data) return;
    const root = document.documentElement;
    const sync = () => applySiteFavicon(document, siteLogoDataUrl, getComputedStyle(root).getPropertyValue("--primary"));
    sync();
    const observer = new MutationObserver(sync);
    observer.observe(root, { attributes: true, attributeFilter: ["class", "data-mode"] });
    return () => observer.disconnect();
  }, [siteLogoDataUrl, !!data]);
  return null;
}
