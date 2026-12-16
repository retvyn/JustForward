#!/usr/bin/env bash
set -euo pipefail

# Work only on the build's private source copy, NEVER edit the shared Go cache.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SOURCE_DIR="$(cd "${1:?runtime source directory required}" && pwd)"
cd "$SOURCE_DIR"
VERSION="$(go list -m -f '{{.Version}}' github.com/go-gost/x)"
[ "$VERSION" = v0.28.1 ] || { echo "[runtime] unsupported go-gost/x version: $VERSION" >&2; exit 1; }
SMUX_VERSION="$(go list -m -f '{{.Version}}' github.com/xtaci/smux)"
[ "$SMUX_VERSION" = v1.5.57 ] || { echo "[runtime] unsupported xtaci/smux version: $SMUX_VERSION" >&2; exit 1; }
go mod download "github.com/go-gost/x@$VERSION" "github.com/xtaci/smux@$SMUX_VERSION"
MODULE_DIR="$(go list -m -f '{{.Dir}}' github.com/go-gost/x)"
SMUX_DIR="$(go list -m -f '{{.Dir}}' github.com/xtaci/smux)"
[ -n "$MODULE_DIR" ] && [ -d "$MODULE_DIR" ]
[ -n "$SMUX_DIR" ] && [ -d "$SMUX_DIR" ]
[ ! -e "$SOURCE_DIR/.justforward-gost-x" ]
[ ! -e "$SOURCE_DIR/.justforward-smux" ]
mkdir "$SOURCE_DIR/.justforward-gost-x" "$SOURCE_DIR/.justforward-smux"
cp -R "$MODULE_DIR/." "$SOURCE_DIR/.justforward-gost-x/"
cp -R "$SMUX_DIR/." "$SOURCE_DIR/.justforward-smux/"
chmod -R u+w "$SOURCE_DIR/.justforward-gost-x" "$SOURCE_DIR/.justforward-smux"
PATCHED="$SOURCE_DIR/.justforward-gost-x"
PATCHED_SMUX="$SOURCE_DIR/.justforward-smux"

# 1. Failover node selector (fifo/ha passive recovery, never return nil route).
cp "$ROOT_DIR/scripts/runtime-patches/selector/justforward_failover"*.go "$PATCHED/selector/"
PARSER="$PATCHED/config/parsing/selector/parse.go"
[ "$(grep -Fc 'strategy = xs.FIFOStrategy[*chain.Node]()' "$PARSER")" = 1 ]
sed 's/strategy = xs.FIFOStrategy\[\*chain.Node\]()/return xs.JustForwardFailoverNodeSelector(cfg.MaxFails, cfg.FailTimeout)/' "$PARSER" > "$PARSER.tmp" && mv -f "$PARSER.tmp" "$PARSER"

# 2. Overlay new source, stub, and test files (UDP IP_PKTINFO/IPV6_RECVPKTINFO,
#    sessionretire graceful mux drain, fail-closed Redis/gRPC-plugin stubs, and
#    regression tests), removing upstream tests for disabled gRPC plugin clients.
rm -f "$PATCHED"/internal/plugin/plugin_test.go \
      "$PATCHED"/*/plugin/grpc_test.go \
      "$PATCHED"/*/*/plugin/grpc_test.go
OVERLAY_DIR="$ROOT_DIR/scripts/runtime-patches/overlay"
if [ -d "$OVERLAY_DIR" ]; then
  cp -R "$OVERLAY_DIR/." "$PATCHED/"
fi

# 3. Apply unified patches (strict required chain + listener close on error,
#    wildcard UDP destination/source-IP preservation, graceful session retirement,
#    route connect failure marking, mux stall/per-address builder, pipe half-close
#    & 64 KiB buffer, forward failover/HTTP/sniffing fixes, auto/hop/bypass
#    security fixes, single-write UDP datagram coalescing, and opt-in MPTCP).
apply_patch() {
  local target_dir="$1"
  local patch_file="$2"
  echo "[runtime] applying patch: $(basename "$patch_file")"
  if command -v patch >/dev/null 2>&1; then
    (cd "$target_dir" && patch -p1 --batch --forward < "$patch_file")
  elif command -v git >/dev/null 2>&1; then
    (cd "$target_dir" && GIT_CEILING_DIRECTORIES="$SOURCE_DIR" git apply --check "$patch_file" && GIT_CEILING_DIRECTORIES="$SOURCE_DIR" git apply "$patch_file")
  else
    echo "[runtime] either patch or git is required to apply runtime patches" >&2
    exit 1
  fi
}

for patch_file in "$ROOT_DIR"/scripts/runtime-patches/smux-patches/*.patch; do
  [ -f "$patch_file" ] || continue
  apply_patch "$PATCHED_SMUX" "$patch_file"
done

for patch_file in "$ROOT_DIR"/scripts/runtime-patches/patches/*.patch; do
  [ -f "$patch_file" ] || continue
  apply_patch "$PATCHED" "$patch_file"
done

go mod edit -replace=github.com/go-gost/x=./.justforward-gost-x -replace=github.com/xtaci/smux=./.justforward-smux
(cd "$PATCHED" && go mod edit -replace=github.com/xtaci/smux=../.justforward-smux)

# Test the exact dependency source subsequently linked into the runtime.
if [ "${JUSTFORWARD_SKIP_RUNTIME_TESTS:-0}" != "1" ]; then
  (
    cd "$PATCHED_SMUX"
    CGO_ENABLED=0 go test -short -run 'TestHalfClose' ./...
  )
  (
    cd "$PATCHED"
    CGO_ENABLED=0 go test -short -tags nomsgpack -p 2 -skip '^(TestNodeProbe|TestHopFailoverWithProbe)' \
      ./selector \
      ./api \
      ./config/parsing/selector \
      ./chain \
      ./config/parsing/bypass \
      ./config/parsing/chain \
      ./config/parsing/hop \
      ./config/parsing/node \
      ./config/parsing/service \
      ./hop \
      ./bypass \
      ./registry \
      ./internal/loader \
      ./cache \
      ./internal/net \
      ./internal/net/dialer \
      ./internal/net/udp \
      ./internal/util/mux \
      ./internal/util/relay \
      ./internal/util/socks \
      ./internal/util/sniffing \
      ./internal/util/forwarder \
      ./internal/util/sessionretire \
      ./handler/auto \
      ./handler/forward/local \
      ./handler/http \
      ./handler/relay \
      ./handler/socks/v5 \
      ./listener/tcp \
      ./listener/udp \
      ./listener/rtcp \
      ./listener/rudp \
      ./listener/quic \
      ./listener/ws \
      ./dialer/tcp \
      ./dialer/tls \
      ./dialer/ws \
      ./dialer/quic \
      ./dialer/mtcp \
      ./dialer/mtls \
      ./dialer/mws \
      ./connector/direct \
      ./connector/relay \
      ./connector/tunnel \
      ./metrics \
      ./admission/plugin \
      ./auth/plugin \
      ./bypass/plugin \
      ./observer/plugin \
      ./resolver/plugin \
      ./sd/plugin
    # Also ensure Linux-specific UDP IP_PKTINFO/IPV6_RECVPKTINFO & MPTCP socket code compile cleanly.
    GOOS=linux go build -tags nomsgpack ./internal/net ./internal/net/dialer ./internal/net/udp ./listener/tcp ./listener/udp ./api
    GOOS=linux go test -tags nomsgpack -c -o /dev/null ./internal/net
    GOOS=linux go test -tags nomsgpack -c -o /dev/null ./api
    GOOS=linux go test -tags nomsgpack -c -o /dev/null ./internal/net/udp
    GOOS=linux go test -tags nomsgpack -c -o /dev/null ./listener/udp
  )
fi
