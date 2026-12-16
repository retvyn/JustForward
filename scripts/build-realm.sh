#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${JUSTFORWARD_REALM_OUT_DIR:-$ROOT_DIR/dist/agent}"
TARGET_ARCH="${1:-all}"

read_pin() {
  sed -nE "s/^export const $1 = \"([^\"]+)\";.*/\1/p" "$ROOT_DIR/shared/runtimeBuild.ts"
}

REALM_VERSION="$(read_pin JUSTFORWARD_REALM_VERSION)"
UPSTREAM_VERSION="$(read_pin JUSTFORWARD_REALM_UPSTREAM_VERSION)"
SOURCE_COMMIT="$(read_pin JUSTFORWARD_REALM_SOURCE_COMMIT)"
SOURCE_SHA256="$(read_pin JUSTFORWARD_REALM_SOURCE_SHA256)"
KAMINARI_VERSION="$(read_pin JUSTFORWARD_REALM_KAMINARI_VERSION)"
KAMINARI_SHA256="$(read_pin JUSTFORWARD_REALM_KAMINARI_SHA256)"
LIGHTWS_VERSION="$(read_pin JUSTFORWARD_REALM_LIGHTWS_VERSION)"
LIGHTWS_SHA256="$(read_pin JUSTFORWARD_REALM_LIGHTWS_SHA256)"

[[ "$REALM_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+-justforward\.[0-9]+$ ]]
[[ "$SOURCE_COMMIT" =~ ^[a-f0-9]{40}$ ]]
[[ "$SOURCE_SHA256" =~ ^[a-f0-9]{64}$ ]]
[[ "$KAMINARI_SHA256" =~ ^[a-f0-9]{64}$ ]]
[[ "$LIGHTWS_SHA256" =~ ^[a-f0-9]{64}$ ]]

if [ -n "${REALM_UPSTREAM_VERSION:-}" ] && [ "${REALM_UPSTREAM_VERSION#v}" != "$UPSTREAM_VERSION" ]; then
  echo "[realm] REALM_UPSTREAM_VERSION differs from the pinned source; update shared/runtimeBuild.ts explicitly" >&2
  exit 1
fi

case "$TARGET_ARCH" in
  all) ARCHS=(amd64 arm64) ;;
  amd64|arm64|native) ARCHS=("$TARGET_ARCH") ;;
  *) echo "Unsupported realm target architecture: $TARGET_ARCH" >&2; exit 1 ;;
esac

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
CACHE_DIR="${JUSTFORWARD_RUNTIME_CACHE_DIR:-$ROOT_DIR/.cache/runtime}"
mkdir -p "$CACHE_DIR"

CACHED_REALM="$CACHE_DIR/realm-$SOURCE_COMMIT.tar.gz"
CACHED_KAMINARI="$CACHE_DIR/kaminari-$KAMINARI_VERSION.crate"
CACHED_LIGHTWS="$CACHE_DIR/lightws-$LIGHTWS_VERSION.crate"
REALM_URL="https://codeload.github.com/zhboner/realm/tar.gz/$SOURCE_COMMIT"
KAMINARI_URL="https://static.crates.io/crates/kaminari/kaminari-$KAMINARI_VERSION.crate"
LIGHTWS_URL="https://static.crates.io/crates/lightws/lightws-$LIGHTWS_VERSION.crate"

SOURCE_TMP="$(mktemp -d)"
CACHE_CANDIDATE=""
CURRENT_CANDIDATE=""
cleanup() {
  rm -rf -- "$SOURCE_TMP" "${CACHE_CANDIDATE:-}" "${CURRENT_CANDIDATE:-}"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

verify_sha256() {
  local expected="$1"
  local file="$2"
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s  %s\n' "$expected" "$file" | sha256sum -c -
  else
    printf '%s  %s\n' "$expected" "$file" | shasum -a 256 -c -
  fi
}

fetch_cached_archive() {
  local cached="$1" expected="$2" url="$3" label="$4" tmp_file
  if [ -f "$cached" ] && verify_sha256 "$expected" "$cached" >/dev/null 2>&1; then
    echo "[realm] reusing verified cached $label: $cached"
    return 0
  fi
  tmp_file="$(mktemp "$CACHE_DIR/.download.XXXXXX")"
  CACHE_CANDIDATE="$tmp_file"
  if ! curl -fsSL --retry 3 --connect-timeout 15 --max-time 120 --max-filesize 20971520 "$url" -o "$tmp_file" \
    || ! verify_sha256 "$expected" "$tmp_file"; then
    rm -f -- "$tmp_file"
    CACHE_CANDIDATE=""
    return 1
  fi
  mv -f -- "$tmp_file" "$cached"
  CACHE_CANDIDATE=""
}

fetch_cached_archive "$CACHED_REALM" "$SOURCE_SHA256" "$REALM_URL" "realm source tarball"
fetch_cached_archive "$CACHED_KAMINARI" "$KAMINARI_SHA256" "$KAMINARI_URL" "kaminari crate"
fetch_cached_archive "$CACHED_LIGHTWS" "$LIGHTWS_SHA256" "$LIGHTWS_URL" "lightws crate"

verify_sha256 "$SOURCE_SHA256" "$CACHED_REALM"
verify_sha256 "$KAMINARI_SHA256" "$CACHED_KAMINARI"
verify_sha256 "$LIGHTWS_SHA256" "$CACHED_LIGHTWS"

tar -xzf "$CACHED_REALM" -C "$SOURCE_TMP"
SOURCE_DIR="$SOURCE_TMP/realm-$SOURCE_COMMIT"
bash "$ROOT_DIR/scripts/patch-realm.sh" "$SOURCE_DIR" "$CACHED_KAMINARI" "$CACHED_LIGHTWS" "$REALM_VERSION"

verify_linux_elf_arch() {
  local bin_path="$1" expected_arch="$2" header_hex
  header_hex="$(od -An -tx1 -N 20 "$bin_path" | tr -d ' \n\r\t')"
  if [ "${header_hex:0:8}" != "7f454c46" ] || [ "${header_hex:8:2}" != "02" ] || [ "${header_hex:10:2}" != "01" ]; then
    echo "[realm] invalid Linux ELF64 LE binary: $bin_path (header=$header_hex)" >&2
    return 1
  fi
  case "$expected_arch/${header_hex:36:4}" in
    amd64/3e00|arm64/b700) return 0 ;;
    *) echo "[realm] ELF machine mismatch for $expected_arch: got ${header_hex:36:4} ($bin_path)" >&2; return 1 ;;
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
  local arch="$1"
  local triple="$2"
  local dest="$3"
  local docker_cache="$CACHE_DIR/docker-rust-musl"
  mkdir -p "$docker_cache/cargo-home" "$docker_cache/tools" "$docker_cache/target"
  echo "[realm] building $triple inside Linux container (rust:1-bookworm + zig 0.17.1 + cargo-zigbuild)"
  docker run --rm \
    --platform linux/amd64 \
    -v "$SOURCE_DIR:/src" \
    -v "$docker_cache/cargo-home:/usr/local/cargo-cache" \
    -v "$docker_cache/tools:/tools-cache" \
    -v "$docker_cache/target:/target-cache" \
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
        ZIG_STAGE="$(mktemp -d "/tools-cache/.zig-${ZIG_VER}.XXXXXX")"
        tar -xJf /tmp/zig.tar.xz -C "${ZIG_STAGE}" --strip-components=1
        rm -rf "${ZIG_DIR}"
        mv -f -- "${ZIG_STAGE}" "${ZIG_DIR}"
        rm -f /tmp/zig.tar.xz
      fi
      if [ ! -x "/tools-cache/cargo-zigbuild" ]; then
        command -v xz >/dev/null 2>&1 || { apt-get update -qq && apt-get install -y -qq --no-install-recommends xz-utils curl ca-certificates >/dev/null; }
        curl -fsSL "https://github.com/rust-cross/cargo-zigbuild/releases/download/${ZIGBUILD_VER}/cargo-zigbuild-x86_64-unknown-linux-musl.tar.xz" -o /tmp/cz.tar.xz
        printf "%s  %s\n" "$ZIGBUILD_SHA" /tmp/cz.tar.xz | sha256sum -c -
        tar -xJf /tmp/cz.tar.xz -C /tmp
        CZ_BIN=""
        while IFS= read -r candidate_bin; do
          CZ_BIN="$candidate_bin"
          break
        done < <(find /tmp -maxdepth 3 -name cargo-zigbuild -type f)
        [ -n "$CZ_BIN" ]
        CZ_STAGE="$(mktemp /tools-cache/.cargo-zigbuild.XXXXXX)"
        cp "$CZ_BIN" "$CZ_STAGE"
        chmod 0755 "$CZ_STAGE"
        mv -f -- "$CZ_STAGE" /tools-cache/cargo-zigbuild
        rm -f /tmp/cz.tar.xz
      fi
      export PATH="${ZIG_DIR}:/tools-cache:$PATH"
      rustup target add "$TARGET_TRIPLE" >/dev/null
      RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=/src=/build" \
        cargo zigbuild --release --locked --target "$TARGET_TRIPLE" --no-default-features --features default-ring --bin realm
      cp "/target-cache/${TARGET_TRIPLE}/release/realm" /src/.docker-realm-out
    '
  cp "$SOURCE_DIR/.docker-realm-out" "$dest"
  rm -f "$SOURCE_DIR/.docker-realm-out"
}

TARGET_DIR="${CARGO_TARGET_DIR:-$SOURCE_DIR/target}"

for arch in "${ARCHS[@]}"; do
  if [ "$arch" = "native" ]; then
    artifact="$OUT_DIR/realm-native"
    candidate="$(mktemp "$OUT_DIR/.realm-native.building.XXXXXX")"
    CURRENT_CANDIDATE="$candidate"
    echo "[realm] building justforward-realm $REALM_VERSION from zhboner/realm $SOURCE_COMMIT for native host"
    (
      cd "$SOURCE_DIR"
      RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$SOURCE_DIR=/src" \
        cargo build --release --locked --no-default-features --features default-ring --bin realm
    )
    cp "$TARGET_DIR/release/realm" "$candidate"
    chmod 0755 "$candidate"
    "$candidate" -v | grep -Fq "justforward-realm $REALM_VERSION "
    "$candidate" -h | grep -Fq -- "--api-unix"
    mv -f -- "$candidate" "$artifact"
    CURRENT_CANDIDATE=""
    continue
  fi

  case "$arch" in
    amd64) triple="x86_64-unknown-linux-musl" ;;
    arm64) triple="aarch64-unknown-linux-musl" ;;
  esac

  artifact="$OUT_DIR/realm-$arch"
  candidate="$(mktemp "$OUT_DIR/.realm-$arch.building.XXXXXX")"
  CURRENT_CANDIDATE="$candidate"
  echo "[realm] building justforward-realm $REALM_VERSION from zhboner/realm $SOURCE_COMMIT for linux/$arch ($triple)"

  if command -v cargo-zigbuild >/dev/null 2>&1 && command -v zig >/dev/null 2>&1 && has_rust_target "$triple"; then
    (
      cd "$SOURCE_DIR"
      RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$SOURCE_DIR=/src" \
        cargo zigbuild --release --locked --target "$triple" --no-default-features --features default-ring --bin realm
    )
    cp "$TARGET_DIR/$triple/release/realm" "$candidate"
  elif command -v cross >/dev/null 2>&1; then
    (
      cd "$SOURCE_DIR"
      cross build --release --locked --target "$triple" --no-default-features --features default-ring --bin realm
    )
    cp "$TARGET_DIR/$triple/release/realm" "$candidate"
  elif [ "$(uname -s)" = "Linux" ] && has_rust_target "$triple" && {
    ([ "$arch" = "amd64" ] && command -v musl-gcc >/dev/null 2>&1) ||
    ([ "$arch" = "arm64" ] && command -v aarch64-linux-musl-gcc >/dev/null 2>&1);
  }; then
    (
      cd "$SOURCE_DIR"
      if [ "$arch" = "amd64" ]; then
        CC_x86_64_unknown_linux_musl=musl-gcc \
        CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
        RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$SOURCE_DIR=/src" \
        cargo build --release --locked --target "$triple" --no-default-features --features default-ring --bin realm
      else
        CC_aarch64_unknown_linux_musl=aarch64-linux-musl-gcc \
        CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-musl-gcc \
        RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$SOURCE_DIR=/src" \
        cargo build --release --locked --target "$triple" --no-default-features --features default-ring --bin realm
      fi
    )
    cp "$TARGET_DIR/$triple/release/realm" "$candidate"
  elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    build_linux_musl_via_docker "$arch" "$triple" "$candidate"
  else
    echo "[realm] missing Linux musl cross-toolchain for $triple (install cargo-zigbuild + zig + rustup target, cross, or run Docker)" >&2
    exit 1
  fi

  chmod 0755 "$candidate"
  verify_linux_elf_arch "$candidate" "$arch"

  # Reject accidental publication of unpatched upstream release artifacts.
  if command -v sha256sum >/dev/null 2>&1; then
    bin_sha="$(sha256sum "$candidate" | awk '{print $1}')"
  else
    bin_sha="$(shasum -a 256 "$candidate" | awk '{print $1}')"
  fi
  case "$arch/$bin_sha" in
    amd64/b1cc335547bea8bb2a88178bef12ec7f2363e36200e7ea1d4e1e67627929bf65|arm64/f4c0318dd86854da483dcb7645b4f39cae2cc3f91c688fef969d53220b949488)
      rm -f -- "$candidate"
      echo "[realm] unexpected upstream binary identity; refusing to publish" >&2
      exit 1 ;;
  esac

  mv -f -- "$candidate" "$artifact"
  CURRENT_CANDIDATE=""
done
