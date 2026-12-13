import { countryLabelPoints } from "../shared/countryLabelPoints";
import { normalizeHostCountryOverride } from "../shared/hostCountry";

const countryNames = new Intl.DisplayNames("en", { type: "region" });
type HostGeoFields = { geoCountryCodeOverride?: string | null; geoCountryCode?: string | null; geoLatitudeMicro?: number | null; geoLongitudeMicro?: number | null };

export function countryCodeToEmoji(countryCode: string | null | undefined) {
  const code = String(countryCode || "").trim().toUpperCase();
  return /^[A-Z]{2}$/.test(code) ? Array.from(code, (c) => String.fromCodePoint(0x1f1e6 + c.charCodeAt(0) - 65)).join("") : "";
}

export function hostGeoForDisplay<T extends HostGeoFields>(host: T) {
  const code = normalizeHostCountryOverride(host.geoCountryCodeOverride);
  if (!code) return { ...host, geoLocationApproximate: false };
  const same = host.geoCountryCode?.trim().toUpperCase() === code;
  const approx = !same || host.geoLatitudeMicro == null || host.geoLongitudeMicro == null;
  const [lat, lng] = countryLabelPoints[code];
  return {
    ...host, geoCountryCode: code, geoCountryName: countryNames.of(code) ?? code, geoEmoji: countryCodeToEmoji(code),
    ...(!same && { geoRegion: null }), ...(approx && { geoLatitudeMicro: Math.round(lat * 1_000_000), geoLongitudeMicro: Math.round(lng * 1_000_000) }),
    geoLocationApproximate: approx,
  };
}
