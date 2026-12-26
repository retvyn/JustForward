#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/lib-rust-musl.sh
source "$ROOT_DIR/scripts/lib-rust-musl.sh"
OUT_DIR="${JUSTFORWARD_DATAPLANE_OUT_DIR:-$ROOT_DIR/dist/dataplane}"
TARGET="${1:-native}"
CACHE_DIR="${JUSTFORWARD_RUNTIME_CACHE_DIR:-$ROOT_DIR/.cache/runtime}"
TARGET_DIR="$(resolve_cargo_target_dir "$ROOT_DIR/dataplane/target")"

mkdir -p -- "$OUT_DIR"
OUT_DIR="$(cd -- "$OUT_DIR" && pwd)"
CURRENT_CANDIDATE=""
trap 'if [ -n "${CURRENT_CANDIDATE:-}" ]; then rm -f -- "$CURRENT_CANDIDATE"; fi' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

build_linux_arch() {
  local arch="$1" triple artifact candidate
  triple="$(linux_musl_triple "$arch" dataplane)"
  artifact="$OUT_DIR/justforward-dataplane-linux-$arch"
  candidate="$artifact.building.$$"; CURRENT_CANDIDATE="$candidate"
  echo "[dataplane] building justforward-dataplane for linux/$arch ($triple)"
  build_linux_musl_binary dataplane "$ROOT_DIR/dataplane" "$ROOT_DIR" "$TARGET_DIR" "$CACHE_DIR" dataplane-target "$arch" justforward-dataplane "$candidate"
  chmod -- 0755 "$candidate"
  verify_linux_elf_arch "$candidate" "$arch" dataplane
  mv -f -- "$candidate" "$artifact"; CURRENT_CANDIDATE=""
}

case "$TARGET" in
  native)
    command -v cargo >/dev/null 2>&1 || { echo "[dataplane] cargo is required to build justforward-dataplane" >&2; exit 1; }
    echo "[dataplane] building native release binary"
    artifact="$OUT_DIR/justforward-dataplane"
    candidate="$artifact.building.$$"; CURRENT_CANDIDATE="$candidate"
    CARGO_TARGET_DIR="$TARGET_DIR" RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--remap-path-prefix=$ROOT_DIR=/src" \
      cargo build --release --locked --manifest-path "$ROOT_DIR/dataplane/Cargo.toml"
    cp -- "$TARGET_DIR/release/justforward-dataplane" "$candidate"
    chmod -- 0755 "$candidate"
    "$candidate" --version | grep -Fq -- "justforward-dataplane "
    "$candidate" -h | grep -Fq -- "--stdio"
    mv -f -- "$candidate" "$artifact"; CURRENT_CANDIDATE="" ;;
  all) build_linux_arch amd64; build_linux_arch arm64 ;;
  amd64|linux-amd64) build_linux_arch amd64 ;;
  arm64|linux-arm64) build_linux_arch arm64 ;;
  *) echo "[dataplane] unsupported target: $TARGET (expected native|all|amd64|arm64|linux-amd64|linux-arm64)" >&2; exit 1 ;;
esac
ls -lh -- "$OUT_DIR"
