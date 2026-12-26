#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/lib-rust-musl.sh
source "$ROOT_DIR/scripts/lib-rust-musl.sh"
OUT_DIR="${JUSTFORWARD_REALM_OUT_DIR:-$ROOT_DIR/dist/agent}"
TARGET_ARCH="${1:-all}"

read_pin() { sed -nE "s/^export const $1 = \"([^\"]+)\";.*/\1/p" "$ROOT_DIR/shared/runtimeBuild.ts"; }
REALM_VERSION="$(read_pin JUSTFORWARD_REALM_VERSION)"
UPSTREAM_VERSION="$(read_pin JUSTFORWARD_REALM_UPSTREAM_VERSION)"
SOURCE_COMMIT="$(read_pin JUSTFORWARD_REALM_SOURCE_COMMIT)"
SOURCE_SHA256="$(read_pin JUSTFORWARD_REALM_SOURCE_SHA256)"
KAMINARI_VERSION="$(read_pin JUSTFORWARD_REALM_KAMINARI_VERSION)"
KAMINARI_SHA256="$(read_pin JUSTFORWARD_REALM_KAMINARI_SHA256)"
LIGHTWS_VERSION="$(read_pin JUSTFORWARD_REALM_LIGHTWS_VERSION)"
LIGHTWS_SHA256="$(read_pin JUSTFORWARD_REALM_LIGHTWS_SHA256)"

[[ "$REALM_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+-justforward\.[0-9]+$ && "$SOURCE_COMMIT" =~ ^[a-f0-9]{40}$ ]]
[[ "$SOURCE_SHA256" =~ ^[a-f0-9]{64}$ && "$KAMINARI_SHA256" =~ ^[a-f0-9]{64}$ && "$LIGHTWS_SHA256" =~ ^[a-f0-9]{64}$ ]]
if [ -n "${REALM_UPSTREAM_VERSION:-}" ] && [ "${REALM_UPSTREAM_VERSION#v}" != "$UPSTREAM_VERSION" ]; then
  echo "[realm] REALM_UPSTREAM_VERSION differs from the pinned source; update shared/runtimeBuild.ts explicitly" >&2; exit 1
fi
case "$TARGET_ARCH" in all) ARCHS=(amd64 arm64) ;; amd64|arm64|native) ARCHS=("$TARGET_ARCH") ;; *) echo "Unsupported realm target architecture: $TARGET_ARCH" >&2; exit 1 ;; esac

mkdir -p "$OUT_DIR" "${CACHE_DIR:=${JUSTFORWARD_RUNTIME_CACHE_DIR:-$ROOT_DIR/.cache/runtime}}"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
SOURCE_TMP="$(mktemp -d)" CACHE_CANDIDATE="" CURRENT_CANDIDATE=""
trap 'rm -rf -- "$SOURCE_TMP" "${CACHE_CANDIDATE:-}" "${CURRENT_CANDIDATE:-}"' EXIT
trap 'exit 130' INT; trap 'exit 143' TERM

fetch_cached() {
  local cached="$1" expected="$2" url="$3" label="$4" tmp
  if [ -f "$cached" ] && verify_sha256 "$expected" "$cached" >/dev/null 2>&1; then echo "[realm] reusing verified cached $label: $cached"; return 0; fi
  tmp="$(mktemp "$CACHE_DIR/.download.XXXXXX")"; CACHE_CANDIDATE="$tmp"
  curl -fsSL --retry 3 --connect-timeout 15 --max-time 120 --max-filesize 20971520 "$url" -o "$tmp" && verify_sha256 "$expected" "$tmp" || { rm -f -- "$tmp"; CACHE_CANDIDATE=""; return 1; }
  mv -f -- "$tmp" "$cached"; CACHE_CANDIDATE=""
}
CACHED_REALM="$CACHE_DIR/realm-$SOURCE_COMMIT.tar.gz"
CACHED_KAMINARI="$CACHE_DIR/kaminari-$KAMINARI_VERSION.crate"
CACHED_LIGHTWS="$CACHE_DIR/lightws-$LIGHTWS_VERSION.crate"
fetch_cached "$CACHED_REALM" "$SOURCE_SHA256" "https://codeload.github.com/zhboner/realm/tar.gz/$SOURCE_COMMIT" "realm source tarball"
fetch_cached "$CACHED_KAMINARI" "$KAMINARI_SHA256" "https://static.crates.io/crates/kaminari/kaminari-$KAMINARI_VERSION.crate" "kaminari crate"
fetch_cached "$CACHED_LIGHTWS" "$LIGHTWS_SHA256" "https://static.crates.io/crates/lightws/lightws-$LIGHTWS_VERSION.crate" "lightws crate"

tar -xzf "$CACHED_REALM" -C "$SOURCE_TMP"
SOURCE_DIR="$SOURCE_TMP/realm-$SOURCE_COMMIT"
bash "$ROOT_DIR/scripts/patch-realm.sh" "$SOURCE_DIR" "$CACHED_KAMINARI" "$CACHED_LIGHTWS" "$REALM_VERSION"
TARGET_DIR="$(resolve_cargo_target_dir "$SOURCE_DIR/target")"

for arch in "${ARCHS[@]}"; do
  artifact="$OUT_DIR/realm-$arch"; candidate="$(mktemp "$OUT_DIR/.realm-$arch.building.XXXXXX")"; CURRENT_CANDIDATE="$candidate"
  if [ "$arch" = "native" ]; then
    echo "[realm] building justforward-realm $REALM_VERSION from zhboner/realm $SOURCE_COMMIT for native host"
    (cd -- "$SOURCE_DIR" && CARGO_TARGET_DIR="$TARGET_DIR" RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--remap-path-prefix=$SOURCE_DIR=/src" cargo build --release --locked --no-default-features --features default-ring --bin realm)
    cp -- "$TARGET_DIR/release/realm" "$candidate"; chmod -- 0755 "$candidate"
    "$candidate" -v | grep -Fq "justforward-realm $REALM_VERSION " && "$candidate" -h | grep -Fq -- "--api-unix"
  else
    triple="$(linux_musl_triple "$arch" realm)"
    echo "[realm] building justforward-realm $REALM_VERSION from zhboner/realm $SOURCE_COMMIT for linux/$arch ($triple)"
    build_linux_musl_binary realm "$SOURCE_DIR" "$SOURCE_DIR" "$TARGET_DIR" "$CACHE_DIR" target "$arch" realm "$candidate" --no-default-features --features default-ring --bin realm
    chmod -- 0755 "$candidate"; verify_linux_elf_arch "$candidate" "$arch" realm
    case "$arch/$(sha256_file "$candidate")" in
      amd64/b1cc335547bea8bb2a88178bef12ec7f2363e36200e7ea1d4e1e67627929bf65|arm64/f4c0318dd86854da483dcb7645b4f39cae2cc3f91c688fef969d53220b949488)
        rm -f -- "$candidate"; echo "[realm] unexpected upstream binary identity; refusing to publish" >&2; exit 1 ;;
    esac
  fi
  mv -f -- "$candidate" "$artifact"; CURRENT_CANDIDATE=""
done
