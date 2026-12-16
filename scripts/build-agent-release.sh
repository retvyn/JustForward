#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$ROOT_DIR/dist/agent"
GO_CACHE_ROOT="${GOCACHE:-}"
GO_HOME_ROOT="${HOME:-}"
XDG_CACHE_ROOT="${XDG_CACHE_HOME:-}"
REQUESTED_VERSION="${1:-}"
MIN_GO_MAJOR=1
MIN_GO_MINOR=27
RAW_VERSION="$REQUESTED_VERSION"
if [ -z "$RAW_VERSION" ]; then
  RAW_VERSION="${JUSTFORWARD_AGENT_VERSION:-}"
fi
if [ -z "$RAW_VERSION" ]; then
  RAW_VERSION="${JUSTFORWARD_VERSION:-}"
fi
if [ -z "$RAW_VERSION" ]; then
  if [[ "${GITHUB_REF:-}" == refs/tags/* ]]; then
    RAW_VERSION="${GITHUB_REF#refs/tags/}"
  elif [ "${GITHUB_REF_TYPE:-}" = "tag" ] && [ -n "${GITHUB_REF_NAME:-}" ]; then
    RAW_VERSION="${GITHUB_REF_NAME}"
  fi
fi
if [ -z "$RAW_VERSION" ]; then
  RAW_VERSION="dev"
fi
VERSION="${RAW_VERSION#[vV]}"
if [ -z "$VERSION" ] || [[ ! "$VERSION" =~ ^[0-9A-Za-z._+-]+$ ]]; then
  echo "[agent] invalid Agent version: ${RAW_VERSION}" >&2
  exit 1
fi
echo "[agent] target Agent version: ${VERSION}"

go_version_number() {
  go version 2>/dev/null | awk '{print $3}' | sed -E 's/^go//; s/[^0-9.].*$//'
}

go_version_supported() {
  local version="$1"
  local major minor patch
  IFS=. read -r major minor patch <<EOF
$version
EOF
  major="${major:-0}"
  minor="${minor:-0}"
  [[ "$major" =~ ^[0-9]+$ ]] || return 1
  [[ "$minor" =~ ^[0-9]+$ ]] || minor=0
  if [ "$major" -gt "$MIN_GO_MAJOR" ]; then
    return 0
  fi
  [ "$major" -eq "$MIN_GO_MAJOR" ] && [ "$minor" -ge "$MIN_GO_MINOR" ]
}

if ! command -v go >/dev/null 2>&1; then
  echo "[agent] Go ${MIN_GO_MAJOR}.${MIN_GO_MINOR}+ is required to build JustForward Agent, but go was not found" >&2
  exit 1
fi
GO_VERSION="$(go_version_number)"
if ! go_version_supported "$GO_VERSION"; then
  echo "[agent] Go ${MIN_GO_MAJOR}.${MIN_GO_MINOR}+ is required to build JustForward Agent; current version is ${GO_VERSION:-unknown}" >&2
  echo "[agent] Install Go ${MIN_GO_MAJOR}.${MIN_GO_MINOR}+ (for example under /usr/local/go) and ensure it is first in PATH" >&2
  exit 1
fi
echo "[agent] using Go $GO_VERSION ($(command -v go))"

mkdir -p "$OUT_DIR"
if [ -n "$GO_CACHE_ROOT" ]; then
  if ! mkdir -p "$GO_CACHE_ROOT" 2>/dev/null || [ ! -w "$GO_CACHE_ROOT" ]; then
    GO_CACHE_ROOT="$ROOT_DIR/.cache/go-build"
  fi
else
  GO_DEFAULT_GOCACHE="$(go env GOCACHE 2>/dev/null || true)"
  if [ -n "$GO_DEFAULT_GOCACHE" ] && [ "$GO_DEFAULT_GOCACHE" != "off" ] && mkdir -p "$GO_DEFAULT_GOCACHE" 2>/dev/null && [ -w "$GO_DEFAULT_GOCACHE" ]; then
    GO_CACHE_ROOT="$GO_DEFAULT_GOCACHE"
  else
    GO_CACHE_ROOT="$ROOT_DIR/.cache/go-build"
  fi
fi
if [ -z "$GO_HOME_ROOT" ] || ! mkdir -p "$GO_HOME_ROOT" 2>/dev/null || [ ! -w "$GO_HOME_ROOT" ]; then
  GO_HOME_ROOT="$ROOT_DIR/.cache/home"
fi
if [ -z "$XDG_CACHE_ROOT" ]; then
  if mkdir -p "$GO_HOME_ROOT/.cache" 2>/dev/null && [ -w "$GO_HOME_ROOT/.cache" ]; then
    XDG_CACHE_ROOT="$GO_HOME_ROOT/.cache"
  else
    XDG_CACHE_ROOT="$ROOT_DIR/.cache"
  fi
elif ! mkdir -p "$XDG_CACHE_ROOT" 2>/dev/null || [ ! -w "$XDG_CACHE_ROOT" ]; then
  XDG_CACHE_ROOT="$ROOT_DIR/.cache"
fi
mkdir -p "$GO_CACHE_ROOT" "$GO_HOME_ROOT" "$XDG_CACHE_ROOT"
export GOCACHE="$GO_CACHE_ROOT"
export HOME="$GO_HOME_ROOT"
export XDG_CACHE_HOME="$XDG_CACHE_ROOT"

STAGE_DIR="$(mktemp -d "$OUT_DIR/.build-agent-release.XXXXXX")"
trap 'rm -rf "$STAGE_DIR"' EXIT

build_one() {
  local goarch="$1"
  local out="$2"
  echo "[agent] building linux/$goarch -> $out"
  (
    cd "$ROOT_DIR/agent"
    CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" GOAMD64=v1 GOARM64=v8.0 \
      go build -mod=readonly -trimpath -buildvcs=false -ldflags "-s -w -X main.Version=$VERSION" -o "$STAGE_DIR/$out" .
  )
  mv -f "$STAGE_DIR/$out" "$OUT_DIR/$out"
}

build_one amd64 justforward-agent-linux-amd64
build_one arm64 justforward-agent-linux-arm64

JUSTFORWARD_RUNTIME_OUT_DIR="$OUT_DIR" bash "$ROOT_DIR/scripts/build-runtime.sh" all
JUSTFORWARD_REALM_OUT_DIR="$OUT_DIR" bash "$ROOT_DIR/scripts/build-realm.sh" all
JUSTFORWARD_DATAPLANE_OUT_DIR="$OUT_DIR" bash "$ROOT_DIR/scripts/build-dataplane.sh" all

ARTIFACTS=(
  justforward-agent-linux-amd64
  justforward-agent-linux-arm64
  justforward-dataplane-linux-amd64
  justforward-dataplane-linux-arm64
  gost-amd64
  gost-arm64
  realm-amd64
  realm-arm64
)
for art in "${ARTIFACTS[@]}"; do
  if [ ! -f "$OUT_DIR/$art" ] || [ ! -s "$OUT_DIR/$art" ]; then
    echo "[agent] missing or empty release artifact: $OUT_DIR/$art" >&2
    exit 1
  fi
done

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$OUT_DIR" && sha256sum "${ARTIFACTS[@]}") > "$STAGE_DIR/SHA256SUMS"
  (cd "$OUT_DIR" && sha256sum -c "$STAGE_DIR/SHA256SUMS" >/dev/null)
elif command -v shasum >/dev/null 2>&1; then
  (cd "$OUT_DIR" && shasum -a 256 "${ARTIFACTS[@]}") > "$STAGE_DIR/SHA256SUMS"
  (cd "$OUT_DIR" && shasum -a 256 -c "$STAGE_DIR/SHA256SUMS" >/dev/null)
else
  echo "[agent] sha256sum or shasum is required to generate SHA256SUMS" >&2
  exit 1
fi
cp "$STAGE_DIR/SHA256SUMS" "$STAGE_DIR/SHA256SUMS.dist"
mv -f "$STAGE_DIR/SHA256SUMS" "$OUT_DIR/SHA256SUMS"
mv -f "$STAGE_DIR/SHA256SUMS.dist" "$ROOT_DIR/dist/SHA256SUMS"

echo "[agent] release artifacts:"
ls -lh "$OUT_DIR"
