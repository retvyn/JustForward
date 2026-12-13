#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST="$ROOT_DIR/dataplane/Cargo.toml"
OUT_DIR="${JUSTFORWARD_DATAPLANE_OUT_DIR:-$ROOT_DIR/dist/dataplane}"
TARGET="${1:-native}"

if ! command -v cargo >/dev/null 2>&1; then
  echo "[dataplane] cargo is required to build justforward-dataplane" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"

REMAP_FLAG="--remap-path-prefix=$ROOT_DIR=/src"

case "$TARGET" in
  native)
    echo "[dataplane] building native release binary"
    RUSTFLAGS="${RUSTFLAGS:-} $REMAP_FLAG" cargo build --release --locked --manifest-path "$MANIFEST"
    cp "$ROOT_DIR/dataplane/target/release/justforward-dataplane" "$OUT_DIR/justforward-dataplane"
    chmod 0755 "$OUT_DIR/justforward-dataplane"
    ;;
  linux-amd64)
    echo "[dataplane] building x86_64-unknown-linux-musl"
    RUSTFLAGS="${RUSTFLAGS:-} $REMAP_FLAG" cargo build --release --locked --manifest-path "$MANIFEST" --target x86_64-unknown-linux-musl
    cp "$ROOT_DIR/dataplane/target/x86_64-unknown-linux-musl/release/justforward-dataplane" \
       "$OUT_DIR/justforward-dataplane-linux-amd64"
    chmod 0755 "$OUT_DIR/justforward-dataplane-linux-amd64"
    ;;
  linux-arm64)
    echo "[dataplane] building aarch64-unknown-linux-musl"
    RUSTFLAGS="${RUSTFLAGS:-} $REMAP_FLAG" cargo build --release --locked --manifest-path "$MANIFEST" --target aarch64-unknown-linux-musl
    cp "$ROOT_DIR/dataplane/target/aarch64-unknown-linux-musl/release/justforward-dataplane" \
       "$OUT_DIR/justforward-dataplane-linux-arm64"
    chmod 0755 "$OUT_DIR/justforward-dataplane-linux-arm64"
    ;;
  *)
    echo "[dataplane] unsupported target: $TARGET (expected native|linux-amd64|linux-arm64)" >&2
    exit 1
    ;;
esac

ls -lh "$OUT_DIR"
