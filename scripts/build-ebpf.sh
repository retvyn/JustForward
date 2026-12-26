#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BPF_SRC="${ROOT_DIR}/bpf/justforward.c"
OUT_DIR="${JUSTFORWARD_EBPF_OUT_DIR:-${ROOT_DIR}/agent/ebpf_assets}"
ARCH_ARG="${1:-all}"

resolve_clang() {
  local explicit_clang="${BPF_CLANG:-${CLANG:-}}"
  if [ -n "${explicit_clang}" ] && command -v "${explicit_clang}" >/dev/null 2>&1; then
    printf '%s' "${explicit_clang}"
    return 0
  fi
  for candidate in /opt/homebrew/opt/llvm/bin/clang /usr/local/opt/llvm/bin/clang clang-18 clang-17 clang-16 clang-15 clang; do
    if command -v "${candidate}" >/dev/null 2>&1; then
      if "${candidate}" -target bpf -x c -c - -o /dev/null <<< 'int x(void){return 0;}' 2>/dev/null; then
        printf '%s' "${candidate}"
        return 0
      fi
    fi
  done
  echo "error: no clang with BPF backend found (set BPF_CLANG or install LLVM clang)" >&2
  exit 1
}

CLANG_BIN="$(resolve_clang)"
mkdir -p "${OUT_DIR}"

compile_target() {
  local arch="$1"
  local target_macro=""
  case "${arch}" in
    amd64) target_macro="__TARGET_ARCH_x86" ;;
    arm64) target_macro="__TARGET_ARCH_arm64" ;;
    *)
      echo "error: unsupported arch '${arch}' (expected amd64, arm64, or all)" >&2
      exit 1
      ;;
  esac
  local out_obj="${OUT_DIR}/jf_bpf_${arch}.o"
  "${CLANG_BIN}" \
    -target bpfel \
    -O2 \
    -g \
    -Wall \
    -Wextra \
    -Werror \
    -Wshadow \
    -Wundef \
    -Wstrict-prototypes \
    -ffile-prefix-map="${ROOT_DIR}=/src" \
    -Wno-unused-value \
    -Wno-pointer-sign \
    -Wno-compare-distinct-pointer-types \
    -D"${target_macro}" \
    -I"${ROOT_DIR}/bpf" \
    -c "${BPF_SRC}" \
    -o "${out_obj}"
  echo "Built ${out_obj} ($(wc -c < "${out_obj}" | tr -d ' ') bytes)"
}

case "${ARCH_ARG}" in
  all)
    compile_target amd64
    compile_target arm64
    ;;
  amd64|arm64)
    compile_target "${ARCH_ARG}"
    ;;
  *)
    echo "usage: $0 [amd64|arm64|all]" >&2
    exit 1
    ;;
esac

(
  cd "${OUT_DIR}"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum jf_bpf_*.o > SHA256SUMS
  else
    shasum -a 256 jf_bpf_*.o > SHA256SUMS
  fi
)
cat "${OUT_DIR}/SHA256SUMS"
