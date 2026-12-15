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

export const AGENT_RELEASE_REQUIRED_ASSETS = [
  ...AGENT_ASSET_NAMES,
  AGENT_RELEASE_CHECKSUM_ASSET,
] as const;

export const AGENT_ASSET_NAME_SET = new Set<string>([
  ...AGENT_ASSET_NAMES,
  ...AGENT_OPTIONAL_ASSET_NAMES,
]);
