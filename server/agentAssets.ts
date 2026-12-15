export const AGENT_ASSET_NAMES = [
  "justforward-agent-linux-amd64",
  "justforward-agent-linux-arm64",
  "gost-amd64",
  "gost-arm64",
  "realm-amd64",
  "realm-arm64",
] as const;

export const AGENT_OPTIONAL_ASSET_NAMES = [
  "justforward-dataplane-linux-amd64",
  "justforward-dataplane-linux-arm64",
] as const;

export const AGENT_RELEASE_CHECKSUM_ASSET = "SHA256SUMS" as const;

export const AGENT_REQUIRED_CHECKSUM_ASSETS = [
  "justforward-agent-linux-amd64",
  "justforward-agent-linux-arm64",
] as const;

export const AGENT_RELEASE_REQUIRED_ASSETS = [
  ...AGENT_ASSET_NAMES,
  AGENT_RELEASE_CHECKSUM_ASSET,
] as const;

export const AGENT_ASSET_NAME_SET = new Set<string>([
  ...AGENT_ASSET_NAMES,
  ...AGENT_OPTIONAL_ASSET_NAMES,
]);

const SHA256SUMS_LINE_RE = /^[a-fA-F0-9]{64}\s+\*?(.+)$/;

/** Parses asset filenames listed in a SHA256SUMS manifest (matching agent/upgrade.go). */
export function parseReleaseSha256SumsAssetNames(content: string): string[] {
  const names: string[] = [];
  const seen = new Set<string>();
  for (const rawLine of String(content || "").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const match = line.match(SHA256SUMS_LINE_RE);
    if (!match) continue;
    const normalized = match[1].trim().replace(/^\.\//, "");
    const base = normalized.split("/").pop() || "";
    if (!base || seen.has(base)) continue;
    seen.add(base);
    names.push(base);
  }
  return names;
}

/** Returns core agent binaries missing from a SHA256SUMS manifest. */
export function missingRequiredChecksumEntries(sha256SumsContent: string): string[] {
  const declared = new Set(parseReleaseSha256SumsAssetNames(sha256SumsContent));
  return AGENT_REQUIRED_CHECKSUM_ASSETS.filter((name) => !declared.has(name));
}

/**
 * Resolves the full set of release assets that must exist before dispatching upgrades.
 * Base assets (`AGENT_RELEASE_REQUIRED_ASSETS`) are always required, and any known optional
 * asset (such as `justforward-dataplane-linux-{amd64,arm64}`) listed in `SHA256SUMS` is also
 * required because `agent/upgrade.go` downloads every matching entry present in `SHA256SUMS`
 * and fails the upgrade if it 404s. Legacy releases without dataplane entries in `SHA256SUMS`
 * remain compatible.
 */
export function resolveRequiredReleaseAssets(sha256SumsContent?: string | null): string[] {
  const required = new Set<string>(AGENT_RELEASE_REQUIRED_ASSETS);
  if (sha256SumsContent) {
    for (const name of parseReleaseSha256SumsAssetNames(sha256SumsContent)) {
      if (AGENT_ASSET_NAME_SET.has(name)) required.add(name);
    }
  }
  return Array.from(required);
}
