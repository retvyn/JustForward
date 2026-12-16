#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${JUSTFORWARD_RUNTIME_OUT_DIR:-$ROOT_DIR/dist/agent}"
TARGET_ARCH="${1:-all}"

read_pin() {
  sed -nE "s/^export const $1 = \"([^\"]+)\";.*/\1/p" "$ROOT_DIR/shared/runtimeBuild.ts"
}
RUNTIME_VERSION="$(read_pin JUSTFORWARD_RUNTIME_VERSION)"
UPSTREAM_VERSION="$(read_pin JUSTFORWARD_RUNTIME_UPSTREAM_VERSION)"
SOURCE_COMMIT="$(read_pin JUSTFORWARD_RUNTIME_SOURCE_COMMIT)"
SOURCE_SHA256="$(read_pin JUSTFORWARD_RUNTIME_SOURCE_SHA256)"
[[ "$RUNTIME_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+-justforward\.[0-9]+$ ]]
[[ "$SOURCE_COMMIT" =~ ^[a-f0-9]{40}$ ]]
[[ "$SOURCE_SHA256" =~ ^[a-f0-9]{64}$ ]]
if [ -n "${GOST_VERSION:-}" ] && [ "${GOST_VERSION#v}" != "$UPSTREAM_VERSION" ]; then
  echo "[runtime] GOST_VERSION differs from the pinned source; update shared/runtimeBuild.ts explicitly" >&2
  exit 1
fi
case "$TARGET_ARCH" in all) ARCHS=(amd64 arm64) ;; amd64|arm64) ARCHS=("$TARGET_ARCH") ;; *) echo "Unsupported architecture: $TARGET_ARCH" >&2; exit 1 ;; esac

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
CACHE_DIR="${JUSTFORWARD_RUNTIME_CACHE_DIR:-$ROOT_DIR/.cache/runtime}"
CACHED_TARBALL="$CACHE_DIR/gost-$SOURCE_COMMIT.tar.gz"
CACHE_CANDIDATE=""
CURRENT_CANDIDATE=""
SOURCE_TMP="$(mktemp -d)"
cleanup() {
  rm -rf -- "$SOURCE_TMP" "${CACHE_CANDIDATE:-}" "${CURRENT_CANDIDATE:-}"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
SOURCE_URL="https://codeload.github.com/go-gost/gost/tar.gz/$SOURCE_COMMIT"

verify_source_tarball() {
  local tarball="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s  %s\n' "$SOURCE_SHA256" "$tarball" | sha256sum -c -
  else
    printf '%s  %s\n' "$SOURCE_SHA256" "$tarball" | shasum -a 256 -c -
  fi
}

if [ -f "$CACHED_TARBALL" ] && verify_source_tarball "$CACHED_TARBALL" >/dev/null 2>&1; then
  echo "[runtime] reusing verified cached source tarball: $CACHED_TARBALL"
  cp "$CACHED_TARBALL" "$SOURCE_TMP/source.tar.gz"
else
  mkdir -p "$CACHE_DIR"
  curl -fsSL --retry 3 --connect-timeout 15 --max-time 120 --max-filesize 10485760 "$SOURCE_URL" -o "$SOURCE_TMP/source.tar.gz"
  verify_source_tarball "$SOURCE_TMP/source.tar.gz"
  CACHE_CANDIDATE="$(mktemp "$CACHE_DIR/.gost-$SOURCE_COMMIT.tar.gz.XXXXXX")"
  cp "$SOURCE_TMP/source.tar.gz" "$CACHE_CANDIDATE"
  mv -f -- "$CACHE_CANDIDATE" "$CACHED_TARBALL"
  CACHE_CANDIDATE=""
fi
verify_source_tarball "$SOURCE_TMP/source.tar.gz"
tar -xzf "$SOURCE_TMP/source.tar.gz" -C "$SOURCE_TMP"
SOURCE_DIR="$SOURCE_TMP/gost-$SOURCE_COMMIT"
MAIN_FILE="$SOURCE_DIR/cmd/gost/main.go"

# Brand version output, drop unused net/http/pprof registration, install the
# lean JustForward component registry, and apply reviewed patches to a private
# dependency copy (never mutating the shared Go module cache).
[ "$(grep -Fc 'fmt.Fprintf(os.Stdout, "gost %s' "$MAIN_FILE")" = 1 ]
[ "$(grep -Fc '_ "net/http/pprof"' "$MAIN_FILE")" = 1 ]
sed -e 's/fmt.Fprintf(os.Stdout, "gost %s/fmt.Fprintf(os.Stdout, "justforward-runtime %s/' \
    -e '/_ "net\/http\/pprof"/d' "$MAIN_FILE" > "$MAIN_FILE.tmp" && mv -f "$MAIN_FILE.tmp" "$MAIN_FILE"
cp "$ROOT_DIR/scripts/runtime-patches/cmd/register.go" "$SOURCE_DIR/cmd/gost/register.go"
cp "$ROOT_DIR/scripts/runtime-patches/cmd/register_test.go" "$SOURCE_DIR/cmd/gost/register_test.go"
bash "$ROOT_DIR/scripts/patch-runtime.sh" "$SOURCE_DIR"

if [ "${JUSTFORWARD_SKIP_RUNTIME_TESTS:-0}" != "1" ]; then
  (
    cd "$SOURCE_DIR"
    CGO_ENABLED=0 go test -mod=readonly -tags nomsgpack ./cmd/gost
  )
fi

for arch in "${ARCHS[@]}"; do
  artifact="$OUT_DIR/gost-$arch"
  candidate="$(mktemp "$OUT_DIR/.gost-$arch.building.XXXXXX")"
  CURRENT_CANDIDATE="$candidate"
  echo "[runtime] building justforward-runtime $RUNTIME_VERSION from go-gost $SOURCE_COMMIT for linux/$arch"
  (
    cd "$SOURCE_DIR"
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" GOAMD64=v1 GOARM64=v8.0 \
      go build -mod=readonly -trimpath -buildvcs=false -tags nomsgpack \
      -ldflags "-s -w -X main.version=$RUNTIME_VERSION" -o "$candidate" ./cmd/gost
  )
  # Distinguish the source build from the audited upstream release artifacts.
  # MD5 is a compatibility check only; SHA256SUMS is the integrity checksum.
  if command -v md5sum >/dev/null 2>&1; then
    md5="$(md5sum "$candidate" | awk '{print $1}')"
  elif command -v md5 >/dev/null 2>&1; then
    md5="$(md5 -q "$candidate")"
  else
    md5=""
  fi
  case "$arch/$md5" in
    amd64/648f19f1688c7cd851593d7f9ed6110a|arm64/72b04e24f8133035d10b651664a055df)
      rm -f -- "$candidate"
      echo "[runtime] unexpected upstream binary identity; refusing to publish" >&2
      exit 1 ;;
  esac
  mv -f -- "$candidate" "$artifact"
  CURRENT_CANDIDATE=""
done
