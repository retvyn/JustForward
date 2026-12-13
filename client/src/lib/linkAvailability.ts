import { t as translateText } from "@/i18n";
import {
  buildLinkAvailabilityIndex as buildSharedLinkAvailabilityIndex,
  resolveLinkAvailability as resolveSharedLinkAvailability,
} from "@shared/linkAvailability";

export {
  LINK_PROBE_FRESH_MS,
  resolveFreshLinkProbe,
  type LinkAvailabilityResult,
  type LinkAvailabilitySource,
  type LinkAvailabilityStatus,
} from "@shared/linkAvailability";

export function resolveLinkAvailability(
  input: Parameters<typeof resolveSharedLinkAvailability>[0],
  now?: number,
) {
  return resolveSharedLinkAvailability(input, now, translateText);
}

export function buildLinkAvailabilityIndex(
  input: Parameters<typeof buildSharedLinkAvailabilityIndex>[0],
) {
  return buildSharedLinkAvailabilityIndex(input, translateText);
}
