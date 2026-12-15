#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST="$ROOT_DIR/dataplane/Cargo.toml"
OUT_DIR="${JUSTFORWARD_DATAPLANE_OUT_DIR:-$ROOT_DIR/dist/dataplane}"
TARGET="${1:-native}"
CACHE_DIR="${JUSTFORWARD_RUNTIME_CACHE_DIR:-$ROOT_DIR/.cache/runtime}"

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

CURRENT_CANDIDATE=""
trap 'rm -f -- "${CURRENT_CANDIDATE:-}" "$ROOT_DIR/dataplane/.docker-dataplane-out"' EXIT

REMAP_FLAG="--remap-path-prefix=$ROOT_DIR=/src"

verify_linux_elf_arch() {
  local bin_path="$1" expected_arch="$2" header_hex
  header_hex="$(od -An -tx1 -N 20 "$bin_path" | tr -d ' \n\r\t')"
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
  local triple="$1"
  if command -v rustup >/dev/null 2>&1; then
    rustup target list --installed 2>/dev/null | grep -Fxq "$triple"
  else
    rustc --print target-libdir --target "$triple" >/dev/null 2>&1
  fi
}

build_linux_musl_via_docker() {
  local triple="$1"
  local dest="$2"
  local docker_cache="$CACHE_DIR/docker-rust-musl"
  mkdir -p "$docker_cache/cargo-home" "$docker_cache/tools" "$docker_cache/dataplane-target"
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

      if [ ! -x "${ZIG_DIR}/zig" ]; then
        apt-get update -qq && apt-get install -y -qq --no-install-recommends xz-utils curl ca-certificates >/dev/null
        curl -fsSL "https://ziglang.org/download/${ZIG_VER}/zig-x86_64-linux-${ZIG_VER}.tar.xz" -o /tmp/zig.tar.xz
        printf "%s  %s\n" "$ZIG_SHA" /tmp/zig.tar.xz | sha256sum -c -
        rm -rf "${ZIG_DIR}" && mkdir -p "${ZIG_DIR}"
        tar -xJf /tmp/zig.tar.xz -C "${ZIG_DIR}" --strip-components=1
        rm -f /tmp/zig.tar.xz
      fi
      if [ ! -x "/tools-cache/cargo-zigbuild" ]; then
        command -v xz >/dev/null 2>&1 || { apt-get update -qq && apt-get install -y -qq --no-install-recommends xz-utils curl ca-certificates >/dev/null; }
        curl -fsSL "https://github.com/rust-cross/cargo-zigbuild/releases/download/${ZIGBUILD_VER}/cargo-zigbuild-x86_64-unknown-linux-musl.tar.xz" -o /tmp/cz.tar.xz
        printf "%s  %s\n" "$ZIGBUILD_SHA" /tmp/cz.tar.xz | sha256sum -c -
        tar -xJf /tmp/cz.tar.xz -C /tmp
        CZ_BIN="$(find /tmp -maxdepth 3 -name cargo-zigbuild -type f | head -n 1)"
        [ -n "$CZ_BIN" ] && cp "$CZ_BIN" /tools-cache/cargo-zigbuild
        chmod 0755 /tools-cache/cargo-zigbuild
        rm -f /tmp/cz.tar.xz
      fi
      export PATH="${ZIG_DIR}:/tools-cache:$PATH"
      rustup target add "$TARGET_TRIPLE" >/dev/null
      RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=/src=/build" \
        cargo zigbuild --release --locked --target "$TARGET_TRIPLE"
      cp "/target-cache/${TARGET_TRIPLE}/release/justforward-dataplane" /src/.docker-dataplane-out
    '
  cp "$ROOT_DIR/dataplane/.docker-dataplane-out" "$dest"
  rm -f "$ROOT_DIR/dataplane/.docker-dataplane-out"
}

build_linux_arch() {
  local arch="$1"
  local triple artifact candidate target_dir
  case "$arch" in
    amd64) triple="x86_64-unknown-linux-musl" ;;
    arm64) triple="aarch64-unknown-linux-musl" ;;
    *) echo "[dataplane] unsupported arch: $arch" >&2; exit 1 ;;
  esac
  target_dir="${CARGO_TARGET_DIR:-$ROOT_DIR/dataplane/target}"
  artifact="$OUT_DIR/justforward-dataplane-linux-$arch"
  candidate="$artifact.building"
  CURRENT_CANDIDATE="$candidate"
  echo "[dataplane] building justforward-dataplane for linux/$arch ($triple)"

  if command -v cargo >/dev/null 2>&1 && command -v cargo-zigbuild >/dev/null 2>&1 && command -v zig >/dev/null 2>&1 && has_rust_target "$triple"; then
    (
      cd "$ROOT_DIR/dataplane"
      RUSTFLAGS="${RUSTFLAGS:-} $REMAP_FLAG" cargo zigbuild --release --locked --target "$triple"
    )
    cp "$target_dir/$triple/release/justforward-dataplane" "$candidate"
  elif command -v cross >/dev/null 2>&1; then
    (cd "$ROOT_DIR/dataplane" && cross build --release --locked --target "$triple")
    cp "$target_dir/$triple/release/justforward-dataplane" "$candidate"
  elif command -v cargo >/dev/null 2>&1 && [ "$(uname -s)" = "Linux" ] && has_rust_target "$triple" && {
    ([ "$arch" = "amd64" ] && command -v musl-gcc >/dev/null 2>&1) ||
    ([ "$arch" = "arm64" ] && command -v aarch64-linux-musl-gcc >/dev/null 2>&1);
  }; then
    if [ "$arch" = "amd64" ]; then
      CC_x86_64_unknown_linux_musl=musl-gcc \
      CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
      RUSTFLAGS="${RUSTFLAGS:-} $REMAP_FLAG" \
      cargo build --release --locked --manifest-path "$MANIFEST" --target "$triple"
    else
      CC_aarch64_unknown_linux_musl=aarch64-linux-musl-gcc \
      CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-musl-gcc \
      RUSTFLAGS="${RUSTFLAGS:-} $REMAP_FLAG" \
      cargo build --release --locked --manifest-path "$MANIFEST" --target "$triple"
    fi
    cp "$target_dir/$triple/release/justforward-dataplane" "$candidate"
  elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    build_linux_musl_via_docker "$triple" "$candidate"
  else
    echo "[dataplane] missing Linux musl cross-toolchain for $triple (install cargo-zigbuild + zig + rustup target, cross, or run Docker)" >&2
    exit 1
  fi

  chmod 0755 "$candidate"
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
    target_dir="${CARGO_TARGET_DIR:-$ROOT_DIR/dataplane/target}"
    artifact="$OUT_DIR/justforward-dataplane"
    candidate="$artifact.building"
    CURRENT_CANDIDATE="$candidate"
    RUSTFLAGS="${RUSTFLAGS:-} $REMAP_FLAG" cargo build --release --locked --manifest-path "$MANIFEST"
    cp "$target_dir/release/justforward-dataplane" "$candidate"
    chmod 0755 "$candidate"
    "$candidate" --version | grep -Fq "justforward-dataplane "
    "$candidate" -h | grep -Fq -- "--stdio"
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

ls -lh "$OUT_DIR"
