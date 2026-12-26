#!/usr/bin/env bash
# Shared helpers for building and verifying static Linux musl Rust binaries.
# Sourced by scripts/build-realm.sh and scripts/build-dataplane.sh.

resolve_cargo_target_dir() { local raw="${CARGO_TARGET_DIR:-$1}"; [[ "$raw" == /* ]] && printf '%s\n' "$raw" || printf '%s\n' "$PWD/$raw"; }
linux_musl_triple() { case "$1" in amd64) printf 'x86_64-unknown-linux-musl\n' ;; arm64) printf 'aarch64-unknown-linux-musl\n' ;; *) echo "[${2:-rust-musl}] unsupported arch: $1" >&2; return 1 ;; esac; }
sha256_file() { command -v sha256sum >/dev/null 2>&1 && sha256sum "$1" | awk '{print $1}' || shasum -a 256 "$1" | awk '{print $1}'; }
verify_sha256() { if command -v sha256sum >/dev/null 2>&1; then printf '%s  %s\n' "$1" "$2" | sha256sum -c -; else printf '%s  %s\n' "$1" "$2" | shasum -a 256 -c -; fi; }

verify_linux_elf_arch() {
  local bin="$1" arch="$2" label="${3:-rust-musl}" hdr
  hdr="$(od -An -tx1 -N 20 < "$bin" | tr -d ' \n\r\t')"
  [ "${hdr:0:12}" = "7f454c460201" ] || { echo "[$label] invalid Linux ELF64 LE binary: $bin (header=$hdr)" >&2; return 1; }
  case "$arch/${hdr:36:4}" in amd64/3e00|arm64/b700) return 0 ;; *) echo "[$label] ELF machine mismatch for $arch: got ${hdr:36:4} ($bin)" >&2; return 1 ;; esac
}

has_rust_target() {
  [ -n "$1" ] || return 1
  if command -v rustup >/dev/null 2>&1; then rustup target list --installed 2>/dev/null | grep -Fxq -- "$1"
  else rustc --print target-libdir --target "$1" >/dev/null 2>&1; fi
}

build_linux_musl_via_docker() {
  local label="$1" src_dir="$2" cache_dir="$3" sub="$4" triple="$5" bin="$6" dest="$7"; shift 7
  local abs_src docker_cache="$cache_dir/docker-rust-musl"
  abs_src="$(cd -- "$src_dir" && pwd)"
  mkdir -p -- "$docker_cache/cargo-home" "$docker_cache/tools" "$docker_cache/$sub"
  docker_cache="$(cd -- "$docker_cache" && pwd)"
  echo "[$label] building $triple inside Linux container (rust:1-bookworm + zig 0.17.1 + cargo-zigbuild)"
  docker run --rm --platform linux/amd64 \
    -v "$abs_src:/src" -v "$docker_cache/cargo-home:/usr/local/cargo-cache" \
    -v "$docker_cache/tools:/tools-cache" -v "$docker_cache/$sub:/target-cache" \
    -e CARGO_HOME=/usr/local/cargo-cache -e CARGO_TARGET_DIR=/target-cache -e "TARGET_TRIPLE=$triple" \
    -w /src rust:1-bookworm bash -euo pipefail -c '
      ZIG_VER="0.17.1" ZIG_DIR="/tools-cache/zig-0.17.1" ZIG_SHA="3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a"
      CZ_VER="v0.24.1" CZ_SHA="f09b180a517af0e4dd4bffc921bb88e5ab705452a9dd948c61e489b3020c68c2"
      TMP_DIRS=(); trap '\''rm -rf -- "${TMP_DIRS[@]}"'\'' EXIT
      fetch_xz() {
        command -v xz >/dev/null 2>&1 || { apt-get update -qq && apt-get install -y -qq --no-install-recommends xz-utils curl ca-certificates >/dev/null; }
        local tmp; tmp="$(mktemp -d /tmp/musl-tool.XXXXXX)"; TMP_DIRS+=("$tmp")
        curl -fsSL "$1" -o "$tmp/a.tar.xz" && printf "%s  %s\n" "$2" "$tmp/a.tar.xz" | sha256sum -c -
        tar -xJf "$tmp/a.tar.xz" -C "$tmp" "${@:3}" && printf "%s\n" "$tmp"
      }
      if [ ! -x "$ZIG_DIR/zig" ]; then
        d="$(fetch_xz "https://ziglang.org/download/${ZIG_VER}/zig-x86_64-linux-${ZIG_VER}.tar.xz" "$ZIG_SHA" --strip-components=1)"
        rm -f -- "$d/a.tar.xz"; st="$(mktemp -d /tools-cache/.zig.XXXXXX)"; TMP_DIRS+=("$st")
        cp -a "$d/." "$st/" && rm -rf -- "$ZIG_DIR" && mv -f -- "$st" "$ZIG_DIR"
      fi
      if [ ! -x /tools-cache/cargo-zigbuild ]; then
        d="$(fetch_xz "https://github.com/rust-cross/cargo-zigbuild/releases/download/${CZ_VER}/cargo-zigbuild-x86_64-unknown-linux-musl.tar.xz" "$CZ_SHA")"
        bin="$(find "$d" -maxdepth 3 -name cargo-zigbuild -type f -print -quit)"; [ -n "$bin" ]
        st="$(mktemp /tools-cache/.cz.XXXXXX)"; TMP_DIRS+=("$st")
        cp -- "$bin" "$st" && chmod 0755 "$st" && mv -f -- "$st" /tools-cache/cargo-zigbuild
      fi
      export PATH="$ZIG_DIR:/tools-cache:$PATH"
      rustup target add "$TARGET_TRIPLE" >/dev/null
      RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--remap-path-prefix=/src=/build" cargo zigbuild --release --locked --target "$TARGET_TRIPLE" ${1+"$@"}
    ' _ ${1+"$@"}
  cp -- "$docker_cache/$sub/$triple/release/$bin" "$dest"
}

build_linux_musl_binary() {
  local label="$1" src="$2" remap="$3" target_dir="$4" cache_dir="$5" sub="$6" arch="$7" bin="$8" dest="$9"; shift 9
  local triple rf="--remap-path-prefix=${remap:-$src}=/src" cc="aarch64-linux-musl-gcc"
  triple="$(linux_musl_triple "$arch" "$label")"; [ "$arch" = "amd64" ] && cc="musl-gcc"
  if command -v cargo >/dev/null 2>&1 && command -v cargo-zigbuild >/dev/null 2>&1 && command -v zig >/dev/null 2>&1 && has_rust_target "$triple"; then
    (cd -- "$src" && CARGO_TARGET_DIR="$target_dir" RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }$rf" cargo zigbuild --release --locked --target "$triple" ${1+"$@"})
  elif command -v cross >/dev/null 2>&1; then
    (cd -- "$src" && CARGO_TARGET_DIR="$target_dir" cross build --release --locked --target "$triple" ${1+"$@"})
  elif command -v cargo >/dev/null 2>&1 && [ "$(uname -s)" = "Linux" ] && has_rust_target "$triple" && command -v "$cc" >/dev/null 2>&1; then
    local ut="${triple//-/_}" lt; lt="$(printf '%s' "$ut" | tr '[:lower:]' '[:upper:]')"
    (cd -- "$src" && env CARGO_TARGET_DIR="$target_dir" "CC_${ut}=$cc" "CARGO_TARGET_${lt}_LINKER=$cc" RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }$rf" cargo build --release --locked --target "$triple" ${1+"$@"})
  elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    build_linux_musl_via_docker "$label" "$src" "$cache_dir" "$sub" "$triple" "$bin" "$dest" ${1+"$@"}; return 0
  else
    echo "[$label] missing Linux musl cross-toolchain for $triple (install cargo-zigbuild + zig + rustup target, cross, or run Docker)" >&2; return 1
  fi
  cp -- "$target_dir/$triple/release/$bin" "$dest"
}
