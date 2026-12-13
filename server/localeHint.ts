import type { Express, Request } from "express";
import { cachedAddressCountry } from "./hostGeo";

export function localeCountryHint(cachedCountry: string | null): string | null {
  const candidate = cachedCountry ? cachedCountry.trim().toUpperCase() : null;
  return candidate && /^[A-Z]{2}$/.test(candidate) && candidate !== "XX" ? candidate : null;
}

export function requestLocaleHint(req: Request) {
  const country = localeCountryHint(cachedAddressCountry(req.ip || ""));
  return { country };
}

export function registerLocaleHintRoute(app: Express) {
  app.get("/api/locale", (req, res) => {
    res.setHeader("Cache-Control", "private, no-store");
    res.json(requestLocaleHint(req));
  });
}
