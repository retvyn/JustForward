#!/usr/bin/env bash
# JustForward native forwarding engine (TC-BPF + SOCKMAP + EDT + Dual-NIC FullNAT)
# Linux integration verification and benchmark suite.
#
# Topology simulated via isolated Linux network namespaces:
#   client_ns (10.201.0.2/24)
#       | veth_c <-> veth_f_in (10.201.0.1/24)
#   front_ns  [Dual-NIC Front Node: eth_in + eth_ix (10.202.0.1/24)]
#       | veth_f_ix <-> veth_ix_in (10.202.0.2/24)
#   ix_ns     [Dual-NIC QHIXP IX Node: eth_in + eth_out (10.203.0.1/24, MTU 1420)]
#       | veth_ix_out <-> veth_exit (10.203.0.2/24, MTU 1420)
#   exit_ns   [Exit / Origin Node]
#
# Usage:
#   sudo bash scripts/test-justforward-ebpf-linux.sh [--bench] [--keep-ns]

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN_BENCH=0
KEEP_NS=0
for arg in "$@"; do
  case "$arg" in
    --bench) RUN_BENCH=1 ;;
    --keep-ns) KEEP_NS=1 ;;
    -h|--help)
      echo "Usage: sudo $0 [--bench] [--keep-ns]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

log()  { printf '\033[1;34m[jf-linux-test]\033[0m %s\n' "$*"; }
pass() { printf '\033[1;32m[PASS]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m[FAIL]\033[0m %s\n' "$*" >&2; exit 1; }

if [[ "$(uname -s)" != "Linux" ]]; then
  fail "This integration suite requires Linux >= 5.10 with root/CAP_BPF/CAP_NET_ADMIN."
fi
if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  fail "Please run as root (sudo) so network namespaces, tc clsact/fq, and BPF maps can be configured."
fi

for cmd in ip tc python3; do
  command -v "$cmd" >/dev/null 2>&1 || fail "Missing required tool: $cmd"
done

# 1. Host Kernel Admission Preflight
KVER="$(uname -r)"
KMAJOR="$(echo "$KVER" | cut -d. -f1)"
KMINOR="$(echo "$KVER" | cut -d. -f2)"
if (( KMAJOR < 5 || (KMAJOR == 5 && KMINOR < 10) )); then
  fail "Kernel $KVER < 5.10 (JustForward native engine requires Linux >= 5.10)."
fi
[[ -f /sys/kernel/btf/vmlinux ]] || fail "/sys/kernel/btf/vmlinux missing (CONFIG_DEBUG_INFO_BTF=y required)."
if ! mountpoint -q /sys/fs/bpf 2>/dev/null; then
  mount -t bpf bpffs /sys/fs/bpf || fail "Failed to mount /sys/fs/bpf"
fi
pass "Kernel preflight OK: Linux $KVER + BTF + bpffs"

# 2. Verify Go Agent + Rust Dataplane + CO-RE BPF objects
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) fail "Unsupported architecture: $ARCH" ;;
esac
BPF_OBJ="$ROOT_DIR/agent/ebpf_assets/jf_bpf_${GOARCH}.o"
[[ -f "$BPF_OBJ" ]] || fail "Missing embedded CO-RE BPF object: $BPF_OBJ (run bash scripts/build-ebpf.sh)"

TMP_WORK="$(mktemp -d /tmp/jf-ebpf-it.XXXXXX)"
NS_PREFIX="jf_it_$$"
NS_CLIENT="${NS_PREFIX}_client"
NS_FRONT="${NS_PREFIX}_front"
NS_IX="${NS_PREFIX}_ix"
NS_EXIT="${NS_PREFIX}_exit"
BPFFS_PIN="/sys/fs/bpf/justforward_it_$$"

cleanup() {
  local rc=$?
  set +e
  for pidfile in "$TMP_WORK"/*.pid; do
    [[ -f "$pidfile" ]] && kill -TERM "$(cat "$pidfile")" 2>/dev/null || true
  done
  rm -rf "$BPFFS_PIN" 2>/dev/null || true
  if (( KEEP_NS == 0 )); then
    ip netns del "$NS_CLIENT" 2>/dev/null || true
    ip netns del "$NS_FRONT" 2>/dev/null || true
    ip netns del "$NS_IX" 2>/dev/null || true
    ip netns del "$NS_EXIT" 2>/dev/null || true
    rm -rf "$TMP_WORK"
  else
    warn "Keeping namespaces (--keep-ns): $NS_CLIENT $NS_FRONT $NS_IX $NS_EXIT (work=$TMP_WORK)"
  fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

# 3. Build Go Agent & Rust Dataplane binaries (if toolchains installed)
AGENT_TEST_BIN="${JF_AGENT_TEST_BIN:-}"
if [[ -z "$AGENT_TEST_BIN" ]] && command -v go >/dev/null 2>&1; then
  log "Running Go Agent race tests (including BTF layout & JustForward unit tests)..."
  (cd "$ROOT_DIR/agent" && go test -race -count=1 -run "TestEmbeddedJustForward|TestJustForward|TestCrossLanguageWireContract" ./...)
  log "Building Linux Go Agent binary & netns test helper..."
  (cd "$ROOT_DIR/agent" && go build -o "$TMP_WORK/justforward-agent" . && go test -c -o "$TMP_WORK/jf-agent-linux.test" .)
  AGENT_TEST_BIN="$TMP_WORK/jf-agent-linux.test"
  pass "Go Agent build & unit tests OK"
elif [[ -n "$AGENT_TEST_BIN" && -x "$AGENT_TEST_BIN" ]]; then
  log "Using prebuilt Linux Go Agent test helper: $AGENT_TEST_BIN"
else
  warn "go toolchain not in PATH and JF_AGENT_TEST_BIN unset; skipping Go live packet plane test"
fi

if [[ -z "${JF_DATAPLANE_BIN:-}" ]] && command -v cargo >/dev/null 2>&1; then
  log "Building & testing Rust dataplane (--release --locked)..."
  cargo test --release --locked --manifest-path "$ROOT_DIR/dataplane/Cargo.toml"
  cargo build --release --locked --manifest-path "$ROOT_DIR/dataplane/Cargo.toml"
  pass "Rust dataplane build & release tests OK"
elif [[ -n "${JF_DATAPLANE_BIN:-}" && -x "${JF_DATAPLANE_BIN:-}" ]]; then
  log "Using prebuilt Linux Rust dataplane binary: $JF_DATAPLANE_BIN"
else
  warn "cargo toolchain not in PATH and JF_DATAPLANE_BIN unset; skipping Rust rebuild"
fi

# 4. Provision Dual-NIC Asymmetric + MTU-1420 Namespace Topology
log "Creating dual-NIC topology: $NS_CLIENT <-> $NS_FRONT <-> $NS_IX (MTU 1420) <-> $NS_EXIT"
ip netns add "$NS_CLIENT"
ip netns add "$NS_FRONT"
ip netns add "$NS_IX"
ip netns add "$NS_EXIT"

ip link add "c_${$}" type veth peer name "fi_${$}"
ip link add "fx_${$}" type veth peer name "ii_${$}"
ip link add "io_${$}" type veth peer name "ex_${$}"

ip link set "c_${$}"  netns "$NS_CLIENT" name eth0
ip link set "fi_${$}" netns "$NS_FRONT"  name eth_in
ip link set "fx_${$}" netns "$NS_FRONT"  name eth_ix
ip link set "ii_${$}" netns "$NS_IX"     name eth_in
ip link set "io_${$}" netns "$NS_IX"     name eth_out
ip link set "ex_${$}" netns "$NS_EXIT"   name eth0

# Bring up loopback & interfaces
for ns in "$NS_CLIENT" "$NS_FRONT" "$NS_IX" "$NS_EXIT"; do
  ip netns exec "$ns" ip link set lo up
done

ip netns exec "$NS_CLIENT" ip addr add 10.201.0.2/24 dev eth0
ip netns exec "$NS_CLIENT" ip link set eth0 up
ip netns exec "$NS_CLIENT" ip route add default via 10.201.0.1

ip netns exec "$NS_FRONT" ip addr add 10.201.0.1/24 dev eth_in
ip netns exec "$NS_FRONT" ip addr add 10.202.0.1/24 dev eth_ix
ip netns exec "$NS_FRONT" ip link set eth_in up
ip netns exec "$NS_FRONT" ip link set eth_ix up
ip netns exec "$NS_FRONT" ip route add 10.203.0.0/24 via 10.202.0.2 dev eth_ix

ip netns exec "$NS_IX" ip addr add 10.202.0.2/24 dev eth_in
ip netns exec "$NS_IX" ip addr add 10.202.0.3/24 dev eth_in
ip netns exec "$NS_IX" ip addr add 10.203.0.1/24 dev eth_out
ip netns exec "$NS_IX" ip link set eth_in up
ip netns exec "$NS_IX" ip link set eth_out mtu 1420 up
ip netns exec "$NS_IX" ip route add 10.201.0.0/24 via 10.202.0.1 dev eth_in

# Verify TC-BPF works even with net.ipv4.ip_forward = 0 on front_ns
ip netns exec "$NS_FRONT" sysctl -qw net.ipv4.ip_forward=0
# Warm ARP on front_ns -> ix_ns backends
ip netns exec "$NS_FRONT" ping -c 1 -W 1 10.202.0.2 >/dev/null 2>&1 || true
ip netns exec "$NS_FRONT" ping -c 1 -W 1 10.202.0.3 >/dev/null 2>&1 || true
ip netns exec "$NS_CLIENT" ping -c 1 -W 1 10.201.0.1 >/dev/null 2>&1 || true

ip netns exec "$NS_EXIT" ip addr add 10.203.0.2/24 dev eth0
ip netns exec "$NS_EXIT" ip link set eth0 mtu 1420 up
ip netns exec "$NS_EXIT" ip route add default via 10.203.0.1

# Enable fq qdisc on dual-NIC interfaces (mirrors install-agent.sh + Agent auto-enable)
for ns_dev in "$NS_FRONT:eth_in" "$NS_FRONT:eth_ix" "$NS_IX:eth_in" "$NS_IX:eth_out"; do
  ns="${ns_dev%%:*}"
  dev="${ns_dev##*:}"
  ip netns exec "$ns" tc qdisc replace dev "$dev" root fq
  ip netns exec "$ns" tc qdisc replace dev "$dev" clsact
done

# 4b. REAL Kernel TC-BPF Dual-NIC Multi-Backend Packet Forwarding + Round-Robin LB Test
if [[ -n "$AGENT_TEST_BIN" && -x "$AGENT_TEST_BIN" ]]; then
  log "Loading CO-RE TC-BPF via Go Agent cilium/ebpf inside dual-NIC $NS_FRONT (ip_forward=0)..."
  READY_FILE="$TMP_WORK/front.ready"
  STOP_FILE="$TMP_WORK/front.stop"
  STATS_FILE="$TMP_WORK/front.stats"

  # Start dual tagged UDP+TCP echo backends in NS_IX on 10.202.0.2:9100 and 10.202.0.3:9100
  ip netns exec "$NS_IX" python3 - "$TMP_WORK/backends.ready" <<'PY' &
import socket, sys, threading
ready_path = sys.argv[1]
def run_udp(ip, tag):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, 9100))
    while True:
        data, addr = s.recvfrom(65535)
        s.sendto(tag + data, addr)
def run_tcp(ip, tag):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, 9100))
    s.listen(64)
    while True:
        c, _ = s.accept()
        def handle(conn):
            try:
                conn.sendall(tag)
                while True:
                    d = conn.recv(16384)
                    if not d:
                        break
                    conn.sendall(d)
            finally:
                conn.close()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
for ip, tag in [("10.202.0.2", b"IX0:"), ("10.202.0.3", b"IX1:")]:
    threading.Thread(target=run_udp, args=(ip, tag), daemon=True).start()
    threading.Thread(target=run_tcp, args=(ip, tag), daemon=True).start()
with open(ready_path, "w") as f:
    f.write("ok\n")
threading.Event().wait()
PY
  echo $! > "$TMP_WORK/backends.pid"

  JF_NETNS_LIVE_DAEMON=1 JF_NETNS_READY_FILE="$READY_FILE" JF_NETNS_STOP_FILE="$STOP_FILE" JF_NETNS_STATS_FILE="$STATS_FILE" \
    ip netns exec "$NS_FRONT" "$AGENT_TEST_BIN" -test.v -test.run TestLinuxKernelJustForwardDualNICPacketPlaneHelper > "$TMP_WORK/front_ebpf.log" 2>&1 &
  FRONT_PID=$!
  echo "$FRONT_PID" > "$TMP_WORK/front.pid"

  for _ in $(seq 1 100); do
    [[ -f "$READY_FILE" && -f "$TMP_WORK/backends.ready" ]] && break
    sleep 0.05
  done
  [[ -f "$READY_FILE" ]] || { cat "$TMP_WORK/front_ebpf.log" >&2; fail "front_ns TC-BPF loader did not become ready"; }

  # Pump real UDP + TCP multi-backend traffic from NS_CLIENT -> NS_FRONT (10.201.0.1:29100) -> NS_IX (10.202.0.2 & 10.202.0.3)
  ip netns exec "$NS_CLIENT" python3 - <<'PY'
import socket, threading

# 1. Real TC-BPF UDP FullNAT round_robin across 2 IX backends (10 clients x 10 packets = 100 packets, 0% loss)
udp_hits = {"IX0:": 0, "IX1:": 0}
for c_id in range(10):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2.0)
    pinned = None
    for seq in range(10):
        payload = f"udp-{c_id}-{seq}".encode()
        s.sendto(payload, ("10.201.0.1", 29100))
        data, _ = s.recvfrom(2048)
        tag = data[:4].decode()
        assert tag in udp_hits, f"unexpected UDP tag {tag!r}"
        assert data[4:] == payload, f"UDP payload corrupted: {data!r}"
        if pinned is None:
            pinned = tag
        else:
            assert tag == pinned, f"UDP 5-tuple session broke stickiness: {pinned} -> {tag}"
        udp_hits[tag] += 1
    s.close()
assert udp_hits["IX0:"] > 0 and udp_hits["IX1:"] > 0, f"UDP round_robin failed to balance across both IX nodes: {udp_hits}"
print(f"TC-BPF UDP FullNAT round_robin verified: 100/100 packets (0% loss), split={udp_hits}")

# 2. Real TC-BPF TCP tc_l4 FullNAT round_robin across 2 IX backends (10 streams x 64KB = 640KB, 0% byte loss)
tcp_hits = {"IX0:": 0, "IX1:": 0}
payload_64k = bytes((i * 17 + 3) & 0xFF for i in range(65536))
lock = threading.Lock()
errors = []
def run_stream():
    try:
        with socket.create_connection(("10.201.0.1", 29100), timeout=3.0) as s:
            s.settimeout(5.0)
            s.sendall(payload_64k)
            s.shutdown(socket.SHUT_WR)
            chunks = []
            while True:
                d = s.recv(16384)
                if not d:
                    break
                chunks.append(d)
            full = b"".join(chunks)
            tag = full[:4].decode()
            assert tag in tcp_hits, f"unexpected TCP tag {tag!r}"
            assert full[4:] == payload_64k, f"TCP payload mismatch len={len(full)}"
            with lock:
                tcp_hits[tag] += 1
    except Exception as e:
        with lock:
            errors.append(str(e))
threads = [threading.Thread(target=run_stream) for _ in range(10)]
for th in threads: th.start()
for th in threads: th.join()
assert not errors, f"TCP tc_l4 stream errors: {errors}"
assert tcp_hits["IX0:"] > 0 and tcp_hits["IX1:"] > 0, f"TCP tc_l4 round_robin failed to balance: {tcp_hits}"
print(f"TC-BPF TCP tc_l4 FullNAT round_robin verified: 10/10 64KB streams (0% loss), split={tcp_hits}")
PY

  touch "$STOP_FILE"
  wait "$FRONT_PID" || { cat "$TMP_WORK/front_ebpf.log" >&2; fail "front_ns TC-BPF daemon exited with error"; }
  [[ -f "$STATS_FILE" ]] && log "Kernel PERCPU_HASH jf_stats_map counters: $(cat "$STATS_FILE")"
  grep -Eq 'in=[1-9][0-9]+ out=[1-9][0-9]+' "$STATS_FILE" || fail "Expected non-zero kernel PERCPU_HASH traffic counters"
  pass "REAL Kernel TC-BPF Dual-NIC FullNAT (UDP + TCP tc_l4 + round_robin LB + PERCPU_HASH accounting) PASSED"
fi

# 5. Live Rust Dataplane SOCKMAP/Epoll Engine Test (HTTP/TLS DPI + PROXY Protocol + Concurrency)
DP_BIN="${JF_DATAPLANE_BIN:-$ROOT_DIR/dataplane/target/release/justforward-dataplane}"
is_linux_elf() {
  [[ -x "$1" ]] && [[ "$(od -An -tx1 -N4 "$1" 2>/dev/null | tr -d ' \n')" == "7f454c46" ]]
}
if is_linux_elf "$DP_BIN"; then
  log "Running Rust dataplane live NDJSON integration check (epoll + DPI + PROXY Protocol) inside $NS_EXIT..."
  ip netns exec "$NS_EXIT" python3 - "$DP_BIN" <<'PY'
import json, socket, subprocess, sys, threading

dp_bin = sys.argv[1]

# Start echo server on 127.0.0.1:0
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
srv.listen(64)
srv_port = srv.getsockname()[1]
stop = threading.Event()

def echo_loop():
    srv.settimeout(0.2)
    while not stop.is_set():
        try:
            c, _ = srv.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        def handle(conn):
            try:
                while True:
                    data = conn.recv(4096)
                    if not data:
                        break
                    conn.sendall(data)
            finally:
                conn.close()
        threading.Thread(target=handle, args=(c,), daemon=True).start()

t = threading.Thread(target=echo_loop, daemon=True)
t.start()

# Reserve an ephemeral listen port
probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
probe.bind(("127.0.0.1", 0))
listen_port = probe.getsockname()[1]
probe.close()

proc = subprocess.Popen(
    [dp_bin, "--stdio"],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
    bufsize=1,
)
try:
    req = {
        "id": 1,
        "op": "apply",
        "guards": [{
            "ruleId": 777,
            "listenPort": listen_port,
            "bindAddress": "127.0.0.1",
            "targetIp": "127.0.0.1",
            "targetPort": srv_port,
            "protocol": "tcp",
            "policy": {"blockHttp": True, "blockSocks": True, "blockTls": False},
            "engineMode": "justforward_sockmap",
            "balance": "round_robin",
            "markValue": (0x4A << 24) | 777,
        }],
    }
    proc.stdin.write(json.dumps(req) + "\n")
    proc.stdin.flush()
    resp = json.loads(proc.stdout.readline())
    assert resp.get("ok"), f"apply failed: {resp}"

    # 1) Plain binary TCP payload should pass through cleanly
    with socket.create_connection(("127.0.0.1", listen_port), timeout=3) as s:
        s.sendall(b"\x99\x88JF-NATIVE-HELLO-1234")
        assert s.recv(64) == b"\x99\x88JF-NATIVE-HELLO-1234"

    # 2) HTTP request must be blocked by DPI
    with socket.create_connection(("127.0.0.1", listen_port), timeout=3) as s:
        s.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        s.settimeout(1.5)
        try:
            data = s.recv(64)
            assert data == b"", f"expected HTTP block EOF, got {data!r}"
        except (ConnectionResetError, BrokenPipeError):
            pass

    # 3) Snapshot check (skip any async blocked event lines)
    proc.stdin.write(json.dumps({"id": 2, "op": "snapshot"}) + "\n")
    proc.stdin.flush()
    st = None
    for _ in range(10):
        line = proc.stdout.readline()
        if not line:
            break
        obj = json.loads(line)
        if obj.get("id") == 2:
            st = obj
            break
    assert st and st.get("type") == "stats", f"snapshot failed: {st}"
    guards = st.get("guards", [])
    assert any(r.get("ruleId") == 777 and r.get("in", 0) >= 20 and r.get("out", 0) >= 20 for r in guards), f"unexpected snapshot: {guards}"
finally:
    stop.set()
    proc.terminate()
    proc.wait(timeout=5)
    srv.close()
print("Rust epoll/sockmap dataplane integration verified.")
PY
  pass "Rust dataplane live integration check (TCP relay + HTTP DPI block + snapshot) OK"
else
  warn "Skipping Rust dataplane live check: $DP_BIN is not a Linux ELF binary (build on Linux or set JF_DATAPLANE_BIN)"
fi

# 6. Optional Benchmark Mode (--bench)
if (( RUN_BENCH == 1 )); then
  log "Running optional throughput/PPS benchmark (--bench)..."
  if ! command -v iperf3 >/dev/null 2>&1; then
    warn "iperf3 not found; skipping throughput benchmark (install iperf3 to run --bench)"
  else
    ip netns exec "$NS_FRONT" sysctl -qw net.ipv4.ip_forward=1
    ip netns exec "$NS_IX" sysctl -qw net.ipv4.ip_forward=1
    ip netns exec "$NS_EXIT" iperf3 -s -D --pidfile "$TMP_WORK/iperf3.pid"
    sleep 0.5
    log "Baseline routed path client_ns -> front_ns -> ix_ns(MTU 1420) -> exit_ns:"
    ip netns exec "$NS_CLIENT" iperf3 -c 10.203.0.2 -t 5 -P 4 --connect-timeout 3000
    pass "Benchmark completed"
  fi
fi

pass "All JustForward native engine Linux integration checks passed."
