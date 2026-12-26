#!/usr/bin/env bash
set -euo pipefail

# Work only on the build's private source copy, NEVER edit shared Cargo caches.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SOURCE_DIR="$(cd "${1:?realm source directory required}" && pwd)"
KAMINARI_TARBALL="${2:?kaminari crate tarball required}"
LIGHTWS_TARBALL="${3:?lightws crate tarball required}"
REALM_VERSION="${4:?realm version required}"

resolve_abs_file() {
  local p="$1"
  [ -f "$p" ] || { echo "[realm] archive not found: $p" >&2; exit 1; }
  printf '%s/%s\n' "$(cd "$(dirname "$p")" && pwd)" "$(basename "$p")"
}
KAMINARI_TARBALL="$(resolve_abs_file "$KAMINARI_TARBALL")"
LIGHTWS_TARBALL="$(resolve_abs_file "$LIGHTWS_TARBALL")"
[[ "$REALM_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+-justforward\.[0-9]+$ ]] || {
  echo "[realm] invalid REALM_VERSION: $REALM_VERSION" >&2
  exit 1
}

cd "$SOURCE_DIR"

# 1. Remove upstream nightly toolchain pin so stable Rust (1.75+) works everywhere.
rm -f "$SOURCE_DIR/rust-toolchain.toml"

# 2. Unpack verified kaminari 0.14.0 and lightws 0.6.14 into vendor/ and apply
#    stable-Rust + kTLS overlays.
rm -rf "$SOURCE_DIR/vendor/kaminari" "$SOURCE_DIR/vendor/lightws"
mkdir -p "$SOURCE_DIR/vendor"
VENDOR_TMP="$(mktemp -d)"
cleanup() {
  rm -rf -- "$VENDOR_TMP"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

first_subdir() {
  local dir="$1" found=""
  while IFS= read -r sub; do
    found="$sub"
    break
  done < <(find "$dir" -mindepth 1 -maxdepth 1 -type d)
  printf '%s\n' "$found"
}

apply_patch_file() {
  local target_dir="$1" patch_file="$2"
  [ -f "$patch_file" ] || { echo "[realm] patch not found: $patch_file" >&2; exit 1; }
  if command -v patch >/dev/null 2>&1; then
    (cd "$target_dir" && patch -p1 --batch --forward < "$patch_file")
  elif command -v git >/dev/null 2>&1; then
    (cd "$target_dir" && git apply --unidiff-zero "$patch_file")
  else
    echo "[realm] neither patch nor git found to apply $patch_file" >&2
    exit 1
  fi
}

mkdir -p "$VENDOR_TMP/kaminari" "$VENDOR_TMP/lightws"
tar -xzf "$KAMINARI_TARBALL" -C "$VENDOR_TMP/kaminari"
KAMINARI_EXTRACTED="$(first_subdir "$VENDOR_TMP/kaminari")"
[ -n "$KAMINARI_EXTRACTED" ] && [ -d "$KAMINARI_EXTRACTED" ]
mv "$KAMINARI_EXTRACTED" "$SOURCE_DIR/vendor/kaminari"
apply_patch_file "$SOURCE_DIR/vendor/kaminari" "$ROOT_DIR/scripts/realm-patches/patches/kaminari.patch"
cat >> "$SOURCE_DIR/vendor/kaminari/Cargo.toml" <<'EOF'

[workspace]

[patch.crates-io]
lightws = { path = "../lightws" }
EOF

tar -xzf "$LIGHTWS_TARBALL" -C "$VENDOR_TMP/lightws"
LIGHTWS_EXTRACTED="$(first_subdir "$VENDOR_TMP/lightws")"
[ -n "$LIGHTWS_EXTRACTED" ] && [ -d "$LIGHTWS_EXTRACTED" ]
mv "$LIGHTWS_EXTRACTED" "$SOURCE_DIR/vendor/lightws"
apply_patch_file "$SOURCE_DIR/vendor/lightws" "$ROOT_DIR/scripts/realm-patches/patches/lightws.patch"
printf '\n[workspace]\n' >> "$SOURCE_DIR/vendor/lightws/Cargo.toml"

# 3. Apply JustForward Realm unified diff patch and overlay genuinely new modules.
apply_patch_file "$SOURCE_DIR" "$ROOT_DIR/scripts/realm-patches/patches/realm.patch"
cp -R "$ROOT_DIR/scripts/realm-patches/overlay/." "$SOURCE_DIR/"

# 4. Brand root Cargo.toml version, enable required tokio runtime features, and
#    wire [patch.crates-io] to local workspace crates + vendor/kaminari.
CARGO_TOML="$SOURCE_DIR/Cargo.toml"
[ "$(grep -Fc 'version = "2.9.6"' "$CARGO_TOML")" = 1 ]
[ "$(grep -Fc 'tokio = { version = "1", features = ["rt"] }' "$CARGO_TOML")" = 1 ]
sed -e "s/^version = \"2\.9\.6\"$/version = \"${REALM_VERSION}\"/" \
    -e 's/^tokio = { version = "1", features = \["rt"\] }$/tokio = { version = "1", features = ["rt", "net", "io-util", "sync", "signal", "time"] }/' \
    -e 's/, "brutal-shutdown"//g' \
    "$CARGO_TOML" > "$CARGO_TOML.tmp" && mv -f "$CARGO_TOML.tmp" "$CARGO_TOML"

cat >> "$CARGO_TOML" <<'EOF'

[patch.crates-io]
realm_io = { path = "realm_io" }
realm_lb = { path = "realm_lb" }
realm_syscall = { path = "realm_syscall" }
realm_hook = { path = "realm_hook" }
kaminari = { path = "vendor/kaminari" }
lightws = { path = "vendor/lightws" }
EOF

# Install pinned Cargo.lock for reproducible transitive crate resolution.
rm -f "$SOURCE_DIR/Cargo.lock" "$SOURCE_DIR/vendor/kaminari/Cargo.lock" "$SOURCE_DIR/vendor/lightws/Cargo.lock"
if [ -f "$ROOT_DIR/scripts/realm-patches/Cargo.lock" ]; then
  cp "$ROOT_DIR/scripts/realm-patches/Cargo.lock" "$SOURCE_DIR/Cargo.lock"
fi

# 5. Run unit & integration tests on the exact patched source unless explicitly skipped.
if [ "${JUSTFORWARD_SKIP_REALM_TESTS:-0}" != "1" ]; then
  echo "[realm] running unit tests on patched lightws, kaminari, realm_lb, realm_core, and realm"
  LOCK_FLAG=()
  if [ -f "$SOURCE_DIR/Cargo.lock" ]; then
    LOCK_FLAG=(--locked)
  fi
  cargo test --manifest-path vendor/lightws/Cargo.toml --features unsafe_auto_mask_write --lib
  cargo test --manifest-path vendor/kaminari/Cargo.toml --features tls-ring,mix --lib
  cargo test ${LOCK_FLAG[@]+"${LOCK_FLAG[@]}"} -p realm_io --lib
  cargo test ${LOCK_FLAG[@]+"${LOCK_FLAG[@]}"} -p realm_lb --lib
  cargo test ${LOCK_FLAG[@]+"${LOCK_FLAG[@]}"} -p realm_core --lib --features proxy,balance,multi-thread,transport,transport-tls-ring,batched-udp
  cargo test ${LOCK_FLAG[@]+"${LOCK_FLAG[@]}"} --no-default-features --features default-ring --lib
  cargo test ${LOCK_FLAG[@]+"${LOCK_FLAG[@]}"} --no-default-features --features default-ring --bin realm
fi
