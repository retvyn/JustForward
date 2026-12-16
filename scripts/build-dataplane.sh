#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST="$ROOT_DIR/dataplane/Cargo.toml"
OUT_DIR="${JUSTFORWARD_DATAPLANE_OUT_DIR:-$ROOT_DIR/dist/dataplane}"
TARGET="${1:-native}"
CACHE_DIR="${JUSTFORWARD_RUNTIME_CACHE_DIR:-$ROOT_DIR/.cache/runtime}"

mkdir -p -- "$OUT_DIR"
OUT_DIR="$(cd -- "$OUT_DIR" && pwd)"

CURRENT_CANDIDATE=""
cleanup() {
  if [ -n "${CURRENT_CANDIDATE:-}" ]; then
    rm -f -- "$CURRENT_CANDIDATE"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

REMAP_FLAG="--remap-path-prefix=$ROOT_DIR=/src"

resolve_target_dir() {
  local raw="${CARGO_TARGET_DIR:-$ROOT_DIR/dataplane/target}"
  case "$raw" in
    /*) printf '%s\n' "$raw" ;;
    *) printf '%s\n' "$PWD/$raw" ;;
  esac
}

verify_linux_elf_arch() {
  local bin_path="$1" expected_arch="$2" header_hex
  header_hex="$(od -An -tx1 -N 20 < "$bin_path" | tr -d ' \n\r\t')"
  if [ "${header_hex:0:8}" != "7f454c46" ] || [ "${header_hex:8:2}" != "02" ] || [ "${header_hex:10:2}" != "01" ]; then
    echo "[dataplane] invalid Linux ELF64 LE binary: $bin_path (header=$header_hex)" >&2
    return 1
  fi
  case "$expected_arch/${header_hex:36:4}" in
    amd64/3e00|arm64/b700) return 0 ;;
    *) echo "[dataplane] ELF machine mismatch for $expected_arch: got ${header_hex:36:4} ($bin_path)" >&2; return 1 ;;
  esac
}

has_rust_target() {
  local triple="$1" installed_targets
  if command -v rustup >/dev/null 2>&1; then
    installed_targets="$(rustup target list --installed 2>/dev/null || true)"
    printf '%s\n' "$installed_targets" | grep -Fxq -- "$triple"
  else
    rustc --print target-libdir --target "$triple" >/dev/null 2>&1
  fi
}

build_linux_musl_via_docker() {
  local triple="$1"
  local dest="$2"
  local docker_cache="$CACHE_DIR/docker-rust-musl"
  mkdir -p -- "$docker_cache/cargo-home" "$docker_cache/tools" "$docker_cache/dataplane-target"
  docker_cache="$(cd -- "$docker_cache" && pwd)"
  echo "[dataplane] building $triple inside Linux container (rust:1-bookworm + zig 0.17.1 + cargo-zigbuild)"
  docker run --rm \
    --platform linux/amd64 \
    -v "$ROOT_DIR/dataplane:/src" \
    -v "$docker_cache/cargo-home:/usr/local/cargo-cache" \
    -v "$docker_cache/tools:/tools-cache" \
    -v "$docker_cache/dataplane-target:/target-cache" \
    -e "CARGO_HOME=/usr/local/cargo-cache" \
    -e "CARGO_TARGET_DIR=/target-cache" \
    -e "TARGET_TRIPLE=$triple" \
    -w /src \
    rust:1-bookworm \
    bash -euo pipefail -c '
      ZIG_VER="0.17.1"
      ZIG_SHA="3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a"
      ZIG_DIR="/tools-cache/zig-${ZIG_VER}"
      ZIGBUILD_VER="v0.24.1"
      ZIGBUILD_SHA="f09b180a517af0e4dd4bffc921bb88e5ab705452a9dd948c61e489b3020c68c2"
      ZIG_TMP=""
      CZ_TMP=""
      CZ_BIN_TMP="/tools-cache/cargo-zigbuild.tmp.$$"
      trap '\''rm -rf -- /tmp/zig.tar.xz /tmp/cz.tar.xz "${ZIG_TMP:-}" "${CZ_TMP:-}" "$CZ_BIN_TMP"'\'' EXIT

      if [ ! -x "${ZIG_DIR}/zig" ]; then
        apt-get update -qq && apt-get install -y -qq --no-install-recommends xz-utils curl ca-certificates >/dev/null
        curl -fsSL "https://ziglang.org/download/${ZIG_VER}/zig-x86_64-linux-${ZIG_VER}.tar.xz" -o /tmp/zig.tar.xz
        printf "%s  %s\n" "$ZIG_SHA" /tmp/zig.tar.xz | sha256sum -c -
        ZIG_TMP="${ZIG_DIR}.tmp.$$"
        rm -rf -- "$ZIG_TMP" && mkdir -p -- "$ZIG_TMP"
        tar -xJf /tmp/zig.tar.xz -C "$ZIG_TMP" --strip-components=1
        rm -f -- /tmp/zig.tar.xz
        rm -rf -- "${ZIG_DIR}"
        mv -f -- "$ZIG_TMP" "${ZIG_DIR}"
        ZIG_TMP=""
      fi
      if [ ! -x "/tools-cache/cargo-zigbuild" ]; then
        command -v xz >/dev/null 2>&1 || { apt-get update -qq && apt-get install -y -qq --no-install-recommends xz-utils curl ca-certificates >/dev/null; }
        curl -fsSL "https://github.com/rust-cross/cargo-zigbuild/releases/download/${ZIGBUILD_VER}/cargo-zigbuild-x86_64-unknown-linux-musl.tar.xz" -o /tmp/cz.tar.xz
        printf "%s  %s\n" "$ZIGBUILD_SHA" /tmp/cz.tar.xz | sha256sum -c -
        CZ_TMP="/tmp/cz.$$"
        rm -rf -- "$CZ_TMP" && mkdir -p -- "$CZ_TMP"
        tar -xJf /tmp/cz.tar.xz -C "$CZ_TMP"
        CZ_BIN="$(find "$CZ_TMP" -maxdepth 3 -name cargo-zigbuild -type f -print -quit)"
        [ -n "$CZ_BIN" ]
        cp -- "$CZ_BIN" "$CZ_BIN_TMP"
        chmod -- 0755 "$CZ_BIN_TMP"
        mv -f -- "$CZ_BIN_TMP" /tools-cache/cargo-zigbuild
        rm -rf -- /tmp/cz.tar.xz "$CZ_TMP"
        CZ_TMP=""
      fi
      export PATH="${ZIG_DIR}:/tools-cache:$PATH"
      rustup target add "$TARGET_TRIPLE" >/dev/null
      RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--remap-path-prefix=/src=/build" \
        cargo zigbuild --release --locked --target "$TARGET_TRIPLE"
    '
  cp -- "$docker_cache/dataplane-target/$triple/release/justforward-dataplane" "$dest"
}

build_linux_arch() {
  local arch="$1"
  local triple artifact candidate target_dir
  case "$arch" in
    amd64) triple="x86_64-unknown-linux-musl" ;;
    arm64) triple="aarch64-unknown-linux-musl" ;;
    *) echo "[dataplane] unsupported arch: $arch" >&2; exit 1 ;;
  esac
  target_dir="$(resolve_target_dir)"
  artifact="$OUT_DIR/justforward-dataplane-linux-$arch"
  candidate="$artifact.building.$$"
  CURRENT_CANDIDATE="$candidate"
  echo "[dataplane] building justforward-dataplane for linux/$arch ($triple)"

  if command -v cargo >/dev/null 2>&1 && command -v cargo-zigbuild >/dev/null 2>&1 && command -v zig >/dev/null 2>&1 && has_rust_target "$triple"; then
    (
      cd -- "$ROOT_DIR/dataplane"
      CARGO_TARGET_DIR="$target_dir" RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }$REMAP_FLAG" cargo zigbuild --release --locked --target "$triple"
    )
    cp -- "$target_dir/$triple/release/justforward-dataplane" "$candidate"
  elif command -v cross >/dev/null 2>&1; then
    (cd -- "$ROOT_DIR/dataplane" && CARGO_TARGET_DIR="$target_dir" cross build --release --locked --target "$triple")
    cp -- "$target_dir/$triple/release/justforward-dataplane" "$candidate"
  elif command -v cargo >/dev/null 2>&1 && [ "$(uname -s)" = "Linux" ] && has_rust_target "$triple" && {
    ([ "$arch" = "amd64" ] && command -v musl-gcc >/dev/null 2>&1) ||
    ([ "$arch" = "arm64" ] && command -v aarch64-linux-musl-gcc >/dev/null 2>&1);
  }; then
    if [ "$arch" = "amd64" ]; then
      CARGO_TARGET_DIR="$target_dir" \
      CC_x86_64_unknown_linux_musl=musl-gcc \
      CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
      RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }$REMAP_FLAG" \
      cargo build --release --locked --manifest-path "$MANIFEST" --target "$triple"
    else
      CARGO_TARGET_DIR="$target_dir" \
      CC_aarch64_unknown_linux_musl=aarch64-linux-musl-gcc \
      CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-musl-gcc \
      RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }$REMAP_FLAG" \
      cargo build --release --locked --manifest-path "$MANIFEST" --target "$triple"
    fi
    cp -- "$target_dir/$triple/release/justforward-dataplane" "$candidate"
  elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    build_linux_musl_via_docker "$triple" "$candidate"
  else
    echo "[dataplane] missing Linux musl cross-toolchain for $triple (install cargo-zigbuild + zig + rustup target, cross, or run Docker)" >&2
    exit 1
  fi

  chmod -- 0755 "$candidate"
  verify_linux_elf_arch "$candidate" "$arch"
  mv -f -- "$candidate" "$artifact"
  CURRENT_CANDIDATE=""
}

case "$TARGET" in
  native)
    if ! command -v cargo >/dev/null 2>&1; then
      echo "[dataplane] cargo is required to build justforward-dataplane" >&2
      exit 1
    fi
    echo "[dataplane] building native release binary"
    target_dir="$(resolve_target_dir)"
    artifact="$OUT_DIR/justforward-dataplane"
    candidate="$artifact.building.$$"
    CURRENT_CANDIDATE="$candidate"
    CARGO_TARGET_DIR="$target_dir" RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }$REMAP_FLAG" cargo build --release --locked --manifest-path "$MANIFEST"
    cp -- "$target_dir/release/justforward-dataplane" "$candidate"
    chmod -- 0755 "$candidate"
    version_out="$("$candidate" --version)"
    printf '%s\n' "$version_out" | grep -Fq -- "justforward-dataplane "
    help_out="$("$candidate" -h)"
    printf '%s\n' "$help_out" | grep -Fq -- "--stdio"
    mv -f -- "$candidate" "$artifact"
    CURRENT_CANDIDATE=""
    ;;
  all)
    build_linux_arch amd64
    build_linux_arch arm64
    ;;
  amd64|linux-amd64)
    build_linux_arch amd64
    ;;
  arm64|linux-arm64)
    build_linux_arch arm64
    ;;
  *)
    echo "[dataplane] unsupported target: $TARGET (expected native|all|amd64|arm64|linux-amd64|linux-arm64)" >&2
    exit 1
    ;;
esac

ls -lh -- "$OUT_DIR"
