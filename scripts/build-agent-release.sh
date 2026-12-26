#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$ROOT_DIR/dist/agent"
MIN_GO_MAJOR=1 MIN_GO_MINOR=27

RAW_VERSION="${1:-${JUSTFORWARD_AGENT_VERSION:-${JUSTFORWARD_VERSION:-}}}"
if [ -z "$RAW_VERSION" ]; then
  if [[ "${GITHUB_REF:-}" == refs/tags/* ]]; then RAW_VERSION="${GITHUB_REF#refs/tags/}"
  elif [ "${GITHUB_REF_TYPE:-}" = "tag" ] && [ -n "${GITHUB_REF_NAME:-}" ]; then RAW_VERSION="$GITHUB_REF_NAME"
  else RAW_VERSION="dev"; fi
fi
VERSION="${RAW_VERSION#[vV]}"
[[ -n "$VERSION" && "$VERSION" =~ ^[0-9A-Za-z._+-]+$ ]] || { echo "[agent] invalid Agent version: $RAW_VERSION" >&2; exit 1; }
echo "[agent] target Agent version: $VERSION"

command -v go >/dev/null 2>&1 || { echo "[agent] Go ${MIN_GO_MAJOR}.${MIN_GO_MINOR}+ is required, but go was not found" >&2; exit 1; }
GO_VERSION="$(go version 2>/dev/null | awk '{print $3}' | sed -E 's/^go//; s/[^0-9.].*$//')"
IFS=. read -r go_maj go_min _ <<< "${GO_VERSION:-0.0}"
if ! [[ "${go_maj:-0}" =~ ^[0-9]+$ && ( "$go_maj" -gt "$MIN_GO_MAJOR" || ( "$go_maj" -eq "$MIN_GO_MAJOR" && "${go_min:-0}" -ge "$MIN_GO_MINOR" ) ) ]]; then
  echo "[agent] Go ${MIN_GO_MAJOR}.${MIN_GO_MINOR}+ is required; current version is ${GO_VERSION:-unknown}" >&2; exit 1
fi
echo "[agent] using Go $GO_VERSION ($(command -v go))"

writable_dir() {
  local cand="$1" fallback="$2"
  if [ -n "$cand" ] && [ "$cand" != "off" ] && mkdir -p "$cand" 2>/dev/null && [ -w "$cand" ]; then printf '%s\n' "$cand"
  else mkdir -p "$fallback"; printf '%s\n' "$fallback"; fi
}
mkdir -p "$OUT_DIR"
HOME="$(writable_dir "${HOME:-}" "$ROOT_DIR/.cache/home")"
GOCACHE="$(writable_dir "${GOCACHE:-$(go env GOCACHE 2>/dev/null || true)}" "$ROOT_DIR/.cache/go-build")"
XDG_CACHE_HOME="$(writable_dir "${XDG_CACHE_HOME:-$HOME/.cache}" "$ROOT_DIR/.cache")"
export GOCACHE HOME XDG_CACHE_HOME

STAGE_DIR="$(mktemp -d "$OUT_DIR/.build-agent-release.XXXXXX")"
trap 'rm -rf "$STAGE_DIR"' EXIT

for arch in amd64 arm64; do
  out="justforward-agent-linux-$arch"
  echo "[agent] building linux/$arch -> $out"
  (cd "$ROOT_DIR/agent" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" GOAMD64=v1 GOARM64=v8.0 \
    go build -mod=readonly -trimpath -buildvcs=false -ldflags "-s -w -X main.Version=$VERSION" -o "$STAGE_DIR/$out" .)
  mv -f "$STAGE_DIR/$out" "$OUT_DIR/$out"
done

JUSTFORWARD_RUNTIME_OUT_DIR="$OUT_DIR" bash "$ROOT_DIR/scripts/build-runtime.sh" all
JUSTFORWARD_REALM_OUT_DIR="$OUT_DIR" bash "$ROOT_DIR/scripts/build-realm.sh" all
JUSTFORWARD_DATAPLANE_OUT_DIR="$OUT_DIR" bash "$ROOT_DIR/scripts/build-dataplane.sh" all

ARTIFACTS=(justforward-agent-linux-amd64 justforward-agent-linux-arm64 justforward-dataplane-linux-amd64 justforward-dataplane-linux-arm64 gost-amd64 gost-arm64 realm-amd64 realm-arm64)
for art in "${ARTIFACTS[@]}"; do
  [ -s "$OUT_DIR/$art" ] || { echo "[agent] missing or empty release artifact: $OUT_DIR/$art" >&2; exit 1; }
done

if command -v sha256sum >/dev/null 2>&1; then SHA_CMD=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then SHA_CMD=(shasum -a 256)
else echo "[agent] sha256sum or shasum is required to generate SHA256SUMS" >&2; exit 1; fi
(cd "$OUT_DIR" && "${SHA_CMD[@]}" "${ARTIFACTS[@]}") > "$STAGE_DIR/SHA256SUMS"
(cd "$OUT_DIR" && "${SHA_CMD[@]}" -c "$STAGE_DIR/SHA256SUMS" >/dev/null)
cp "$STAGE_DIR/SHA256SUMS" "$STAGE_DIR/SHA256SUMS.dist"
mv -f "$STAGE_DIR/SHA256SUMS" "$OUT_DIR/SHA256SUMS"
mv -f "$STAGE_DIR/SHA256SUMS.dist" "$ROOT_DIR/dist/SHA256SUMS"
echo "[agent] release artifacts:"
ls -lh "$OUT_DIR"
