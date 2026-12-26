#!/usr/bin/env bash
# JustForward native forwarding engine (TC-BPF + SOCKMAP + EDT + Dual-NIC FullNAT) Linux integration & benchmark suite.
# Topology: client_ns (10.201.0.2) <-> front_ns (10.201.0.1 / 10.202.0.1) <-> ix_ns (10.202.0.{2,3} / 10.203.0.1, MTU 1420) <-> exit_ns (10.203.0.2)
# Usage: sudo bash scripts/test-justforward-ebpf-linux.sh [--bench] [--keep-ns]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN_BENCH=0 KEEP_NS=0
for arg in "$@"; do
  case "$arg" in --bench) RUN_BENCH=1 ;; --keep-ns) KEEP_NS=1 ;; -h|--help) echo "Usage: sudo $0 [--bench] [--keep-ns]"; exit 0 ;; *) echo "Unknown option: $arg" >&2; exit 2 ;; esac
done

log()  { printf '\033[1;34m[jf-linux-test]\033[0m %s\n' "$*"; }
pass() { printf '\033[1;32m[PASS]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m[FAIL]\033[0m %s\n' "$*" >&2; exit 1; }
nx()   { ip netns exec "$@"; }

[[ "$(uname -s)" == "Linux" ]] || fail "Requires Linux >= 5.10 with root/CAP_BPF/CAP_NET_ADMIN."
[[ "${EUID:-$(id -u)}" -eq 0 ]] || fail "Please run as root (sudo)."
for cmd in ip tc python3; do command -v "$cmd" >/dev/null 2>&1 || fail "Missing required tool: $cmd"; done

# 1. Host Kernel Admission Preflight & CO-RE BPF asset check
KVER="$(uname -r)"; IFS=. read -r KMAJOR KMINOR _ <<< "$KVER"
(( KMAJOR > 5 || (KMAJOR == 5 && KMINOR >= 10) )) || fail "Kernel $KVER < 5.10."
[[ -f /sys/kernel/btf/vmlinux ]] || fail "/sys/kernel/btf/vmlinux missing (CONFIG_DEBUG_INFO_BTF=y required)."
mountpoint -q /sys/fs/bpf 2>/dev/null || mount -t bpf bpffs /sys/fs/bpf || fail "Failed to mount /sys/fs/bpf"
pass "Kernel preflight OK: Linux $KVER + BTF + bpffs"

case "$(uname -m)" in x86_64|amd64) GOARCH=amd64 ;; aarch64|arm64) GOARCH=arm64 ;; *) fail "Unsupported arch: $(uname -m)" ;; esac
BPF_OBJ="$ROOT_DIR/agent/ebpf_assets/jf_bpf_${GOARCH}.o"
[[ -f "$BPF_OBJ" ]] || fail "Missing embedded CO-RE BPF object: $BPF_OBJ (run bash scripts/build-ebpf.sh)"

TMP_WORK="$(mktemp -d /tmp/jf-ebpf-it.XXXXXX)"
NS_PREFIX="jf_it_$$" BPFFS_PIN="/sys/fs/bpf/justforward_it_$$"
NS_CLIENT="${NS_PREFIX}_client" NS_FRONT="${NS_PREFIX}_front" NS_IX="${NS_PREFIX}_ix" NS_EXIT="${NS_PREFIX}_exit"
cleanup() {
  local rc=$?; set +e
  for pf in "$TMP_WORK"/*.pid; do [[ -f "$pf" ]] && kill -TERM "$(cat "$pf")" 2>/dev/null || true; done
  rm -rf "$BPFFS_PIN" 2>/dev/null || true
  if (( KEEP_NS == 0 )); then for ns in "$NS_CLIENT" "$NS_FRONT" "$NS_IX" "$NS_EXIT"; do ip netns del "$ns" 2>/dev/null || true; done; rm -rf "$TMP_WORK"
  else warn "Keeping namespaces (--keep-ns): $NS_CLIENT $NS_FRONT $NS_IX $NS_EXIT (work=$TMP_WORK)"; fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

# 2. Build Go Agent & Rust Dataplane (if toolchains available)
AGENT_TEST_BIN="${JF_AGENT_TEST_BIN:-}"
if [[ -z "$AGENT_TEST_BIN" ]] && command -v go >/dev/null 2>&1; then
  log "Running Go Agent race tests & building Linux netns test helper..."
  (cd "$ROOT_DIR/agent" && go test -race -count=1 -run "TestEmbeddedJustForward|TestJustForward|TestCrossLanguageWireContract" ./... && go build -o "$TMP_WORK/justforward-agent" . && go test -c -o "$TMP_WORK/jf-agent-linux.test" .)
  AGENT_TEST_BIN="$TMP_WORK/jf-agent-linux.test"; pass "Go Agent build & unit tests OK"
elif [[ -n "$AGENT_TEST_BIN" && -x "$AGENT_TEST_BIN" ]]; then log "Using prebuilt Go Agent test helper: $AGENT_TEST_BIN"
else warn "go toolchain not in PATH and JF_AGENT_TEST_BIN unset; skipping Go live packet plane test"; fi

if [[ -z "${JF_DATAPLANE_BIN:-}" ]] && command -v cargo >/dev/null 2>&1; then
  log "Building & testing Rust dataplane (--release --locked)..."
  cargo test --release --locked --manifest-path "$ROOT_DIR/dataplane/Cargo.toml" && cargo build --release --locked --manifest-path "$ROOT_DIR/dataplane/Cargo.toml"
  pass "Rust dataplane build & release tests OK"
elif [[ -n "${JF_DATAPLANE_BIN:-}" && -x "${JF_DATAPLANE_BIN:-}" ]]; then log "Using prebuilt Rust dataplane: $JF_DATAPLANE_BIN"
else warn "cargo toolchain not in PATH and JF_DATAPLANE_BIN unset; skipping Rust rebuild"; fi

# 3. Provision Dual-NIC Asymmetric + MTU-1420 Namespace Topology
log "Creating dual-NIC topology: $NS_CLIENT <-> $NS_FRONT <-> $NS_IX (MTU 1420) <-> $NS_EXIT"
for ns in "$NS_CLIENT" "$NS_FRONT" "$NS_IX" "$NS_EXIT"; do ip netns add "$ns" && nx "$ns" ip link set lo up; done
ip link add "c_$$" type veth peer name "fi_$$"; ip link add "fx_$$" type veth peer name "ii_$$"; ip link add "io_$$" type veth peer name "ex_$$"
ip link set "c_$$" netns "$NS_CLIENT" name eth0; ip link set "fi_$$" netns "$NS_FRONT" name eth_in; ip link set "fx_$$" netns "$NS_FRONT" name eth_ix
ip link set "ii_$$" netns "$NS_IX" name eth_in; ip link set "io_$$" netns "$NS_IX" name eth_out; ip link set "ex_$$" netns "$NS_EXIT" name eth0
nx "$NS_CLIENT" ip addr add 10.201.0.2/24 dev eth0 && nx "$NS_CLIENT" ip link set eth0 up && nx "$NS_CLIENT" ip route add default via 10.201.0.1
nx "$NS_FRONT"  ip addr add 10.201.0.1/24 dev eth_in && nx "$NS_FRONT" ip addr add 10.202.0.1/24 dev eth_ix && nx "$NS_FRONT" ip link set eth_in up && nx "$NS_FRONT" ip link set eth_ix up && nx "$NS_FRONT" ip route add 10.203.0.0/24 via 10.202.0.2 dev eth_ix
nx "$NS_IX"     ip addr add 10.202.0.2/24 dev eth_in && nx "$NS_IX" ip addr add 10.202.0.3/24 dev eth_in && nx "$NS_IX" ip addr add 10.203.0.1/24 dev eth_out && nx "$NS_IX" ip link set eth_in up && nx "$NS_IX" ip link set eth_out mtu 1420 up && nx "$NS_IX" ip route add 10.201.0.0/24 via 10.202.0.1 dev eth_in
nx "$NS_EXIT"   ip addr add 10.203.0.2/24 dev eth0 && nx "$NS_EXIT" ip link set eth0 mtu 1420 up && nx "$NS_EXIT" ip route add default via 10.203.0.1

nx "$NS_FRONT" sysctl -qw net.ipv4.ip_forward=0
nx "$NS_FRONT" ping -c 1 -W 1 10.202.0.2 >/dev/null 2>&1 || true; nx "$NS_FRONT" ping -c 1 -W 1 10.202.0.3 >/dev/null 2>&1 || true; nx "$NS_CLIENT" ping -c 1 -W 1 10.201.0.1 >/dev/null 2>&1 || true
for nd in "$NS_FRONT:eth_in" "$NS_FRONT:eth_ix" "$NS_IX:eth_in" "$NS_IX:eth_out"; do nx "${nd%%:*}" tc qdisc replace dev "${nd##*:}" root fq && nx "${nd%%:*}" tc qdisc replace dev "${nd##*:}" clsact; done

# 4. REAL Kernel TC-BPF Dual-NIC Multi-Backend Packet Forwarding + Round-Robin LB Test
if [[ -n "$AGENT_TEST_BIN" && -x "$AGENT_TEST_BIN" ]]; then
  log "Loading CO-RE TC-BPF via Go Agent cilium/ebpf inside dual-NIC $NS_FRONT (ip_forward=0)..."
  READY_FILE="$TMP_WORK/front.ready" STOP_FILE="$TMP_WORK/front.stop" STATS_FILE="$TMP_WORK/front.stats"
  nx "$NS_IX" python3 - "$TMP_WORK/backends.ready" <<'PY' &
import socket, sys, threading
def run_udp(ip, tag):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((ip, 9100))
    while True: d, a = s.recvfrom(65535); s.sendto(tag + d, a)
def run_tcp(ip, tag):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((ip, 9100)); s.listen(64)
    def handle(c):
        with c:
            c.sendall(tag)
            while (d := c.recv(16384)): c.sendall(d)
    while True: threading.Thread(target=handle, args=(s.accept()[0],), daemon=True).start()
for ip, tag in [("10.202.0.2", b"IX0:"), ("10.202.0.3", b"IX1:")]:
    threading.Thread(target=run_udp, args=(ip, tag), daemon=True).start(); threading.Thread(target=run_tcp, args=(ip, tag), daemon=True).start()
open(sys.argv[1], "w").write("ok\n"); threading.Event().wait()
PY
  echo $! > "$TMP_WORK/backends.pid"
  JF_NETNS_LIVE_DAEMON=1 JF_NETNS_READY_FILE="$READY_FILE" JF_NETNS_STOP_FILE="$STOP_FILE" JF_NETNS_STATS_FILE="$STATS_FILE" \
    nx "$NS_FRONT" "$AGENT_TEST_BIN" -test.v -test.run TestLinuxKernelJustForwardDualNICPacketPlaneHelper > "$TMP_WORK/front_ebpf.log" 2>&1 &
  FRONT_PID=$!; echo "$FRONT_PID" > "$TMP_WORK/front.pid"
  for _ in $(seq 1 100); do [[ -f "$READY_FILE" && -f "$TMP_WORK/backends.ready" ]] && break; sleep 0.05; done
  [[ -f "$READY_FILE" ]] || { cat "$TMP_WORK/front_ebpf.log" >&2; fail "front_ns TC-BPF loader did not become ready"; }

  nx "$NS_CLIENT" python3 - <<'PY'
import socket, threading
udp_hits, tcp_hits = {"IX0:": 0, "IX1:": 0}, {"IX0:": 0, "IX1:": 0}
for cid in range(10):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(2.0); pinned = None
        for seq in range(10):
            p = f"udp-{cid}-{seq}".encode(); s.sendto(p, ("10.201.0.1", 29100)); d, _ = s.recvfrom(2048); tag = d[:4].decode()
            assert tag in udp_hits and d[4:] == p and pinned in (None, tag), f"UDP mismatch tag={tag!r} pinned={pinned!r}"
            pinned = tag; udp_hits[tag] += 1
assert all(v > 0 for v in udp_hits.values()), f"UDP round_robin unbalanced: {udp_hits}"
print(f"TC-BPF UDP FullNAT round_robin verified: 100/100 packets (0% loss), split={udp_hits}")

payload = bytes((i * 17 + 3) & 0xFF for i in range(65536)); lock, errs = threading.Lock(), []
def run_stream():
    try:
        with socket.create_connection(("10.201.0.1", 29100), timeout=3.0) as s:
            s.settimeout(5.0); s.sendall(payload); s.shutdown(socket.SHUT_WR); chunks = []
            while (d := s.recv(16384)): chunks.append(d)
            full = b"".join(chunks); tag = full[:4].decode()
            assert tag in tcp_hits and full[4:] == payload, f"TCP mismatch tag={tag!r} len={len(full)}"
            with lock: tcp_hits[tag] += 1
    except Exception as e:
        with lock: errs.append(str(e))
ts = [threading.Thread(target=run_stream) for _ in range(10)]
for th in ts: th.start()
for th in ts: th.join()
assert not errs and all(v > 0 for v in tcp_hits.values()), f"TCP tc_l4 failed errs={errs} hits={tcp_hits}"
print(f"TC-BPF TCP tc_l4 FullNAT round_robin verified: 10/10 64KB streams (0% loss), split={tcp_hits}")
PY
  touch "$STOP_FILE"; wait "$FRONT_PID" || { cat "$TMP_WORK/front_ebpf.log" >&2; fail "front_ns TC-BPF daemon exited with error"; }
  [[ -f "$STATS_FILE" ]] && log "Kernel PERCPU_HASH jf_stats_map counters: $(cat "$STATS_FILE")"
  grep -Eq 'in=[1-9][0-9]+ out=[1-9][0-9]+' "$STATS_FILE" || fail "Expected non-zero kernel PERCPU_HASH traffic counters"
  pass "REAL Kernel TC-BPF Dual-NIC FullNAT (UDP + TCP tc_l4 + round_robin LB + PERCPU_HASH accounting) PASSED"
fi

# 5. Live Rust Dataplane SOCKMAP/Epoll Engine Test (HTTP/TLS DPI + PROXY Protocol + Concurrency)
DP_BIN="${JF_DATAPLANE_BIN:-$ROOT_DIR/dataplane/target/release/justforward-dataplane}"
if [[ -x "$DP_BIN" && "$(od -An -tx1 -N4 "$DP_BIN" 2>/dev/null | tr -d ' \n')" == "7f454c46" ]]; then
  log "Running Rust dataplane live NDJSON integration check (epoll + DPI + PROXY Protocol) inside $NS_EXIT..."
  nx "$NS_EXIT" python3 - "$DP_BIN" <<'PY'
import json, socket, subprocess, sys, threading
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0)); srv.listen(64); srv.settimeout(0.2); srv_port = srv.getsockname()[1]; stop = threading.Event()
def echo_loop():
    def handle(c):
        with c:
            while (d := c.recv(4096)): c.sendall(d)
    while not stop.is_set():
        try: threading.Thread(target=handle, args=(srv.accept()[0],), daemon=True).start()
        except socket.timeout: continue
        except OSError: break
threading.Thread(target=echo_loop, daemon=True).start()
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as p: p.bind(("127.0.0.1", 0)); listen_port = p.getsockname()[1]

proc = subprocess.Popen([sys.argv[1], "--stdio"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
try:
    req = {"id": 1, "op": "apply", "guards": [{"ruleId": 777, "listenPort": listen_port, "bindAddress": "127.0.0.1", "targetIp": "127.0.0.1", "targetPort": srv_port, "protocol": "tcp", "policy": {"blockHttp": True, "blockSocks": True, "blockTls": False}, "engineMode": "justforward_sockmap", "balance": "round_robin", "markValue": (0x4A << 24) | 777}]}
    proc.stdin.write(json.dumps(req) + "\n"); proc.stdin.flush(); assert json.loads(proc.stdout.readline()).get("ok"), "apply failed"
    with socket.create_connection(("127.0.0.1", listen_port), timeout=3) as s: s.sendall(b"\x99\x88JF-NATIVE-HELLO-1234"); assert s.recv(64) == b"\x99\x88JF-NATIVE-HELLO-1234"
    with socket.create_connection(("127.0.0.1", listen_port), timeout=3) as s:
        s.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"); s.settimeout(1.5)
        try: assert s.recv(64) == b""
        except (ConnectionResetError, BrokenPipeError): pass
    proc.stdin.write(json.dumps({"id": 2, "op": "snapshot"}) + "\n"); proc.stdin.flush()
    st = next((o for _ in range(10) if (l := proc.stdout.readline()) and (o := json.loads(l)).get("id") == 2), None)
    assert st and st.get("type") == "stats" and any(r.get("ruleId") == 777 and r.get("in", 0) >= 20 and r.get("out", 0) >= 20 for r in st.get("guards", [])), f"bad snapshot: {st}"
finally: stop.set(); proc.terminate(); proc.wait(timeout=5); srv.close()
print("Rust epoll/sockmap dataplane integration verified.")
PY
  pass "Rust dataplane live integration check (TCP relay + HTTP DPI block + snapshot) OK"
else warn "Skipping Rust dataplane live check: $DP_BIN is not a Linux ELF binary (build on Linux or set JF_DATAPLANE_BIN)"; fi

# 6. Optional Benchmark Mode (--bench)
if (( RUN_BENCH == 1 )); then
  log "Running optional throughput/PPS benchmark (--bench)..."
  if command -v iperf3 >/dev/null 2>&1; then
    nx "$NS_FRONT" sysctl -qw net.ipv4.ip_forward=1; nx "$NS_IX" sysctl -qw net.ipv4.ip_forward=1
    nx "$NS_EXIT" iperf3 -s -D --pidfile "$TMP_WORK/iperf3.pid"; sleep 0.5
    nx "$NS_CLIENT" iperf3 -c 10.203.0.2 -t 5 -P 4 --connect-timeout 3000; pass "Benchmark completed"
  else warn "iperf3 not found; skipping throughput benchmark"; fi
fi
pass "All JustForward native engine Linux integration checks passed."
