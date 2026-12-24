package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
)

func TestEmbeddedJustForwardBPFSpecAndABIPairing(t *testing.T) {
	const bpfFNoCommonLRU uint32 = 1 << 1
	if jfBPFRuleFlagRateLimited != 1<<4 {
		t.Fatalf("expected jfBPFRuleFlagRateLimited == 1<<4, got %d", jfBPFRuleFlagRateLimited)
	}
	if unsafe.Sizeof(jfBPFNatFwdVal{})%8 != 0 || unsafe.Sizeof(jfBPFNatRevVal{})%8 != 0 {
		t.Fatalf("NAT map values must be 8-byte aligned: fwd=%d rev=%d",
			unsafe.Sizeof(jfBPFNatFwdVal{}), unsafe.Sizeof(jfBPFNatRevVal{}))
	}

	for _, arch := range []string{"amd64", "arm64"} {
		spec, err := loadJustForwardCollectionSpec(arch)
		if err != nil {
			t.Fatalf("loadJustForwardCollectionSpec(%s) failed: %v", arch, err)
		}
		expectedProgs := map[string]ebpf.ProgramType{
			"jf_tc_ingress":      ebpf.SchedCLS,
			"jf_tc_egress":       ebpf.SchedCLS,
			"jf_sockmap_parser":  ebpf.SkSKB,
			"jf_sockmap_verdict": ebpf.SkSKB,
			"jf_xdp_udp_ingress": ebpf.XDP,
		}
		for progName, wantType := range expectedProgs {
			ps := spec.Programs[progName]
			if ps == nil {
				t.Fatalf("arch=%s missing expected BPF program %q", arch, progName)
			}
			if ps.Type != wantType {
				t.Fatalf("arch=%s prog=%s type=%v want=%v", arch, progName, ps.Type, wantType)
			}
		}

		expectedMaps := map[string]struct {
			typ       ebpf.MapType
			keySize   uint32
			valueSize uint32
			wantFlags uint32
		}{
			"jf_rules_map":        {ebpf.Hash, uint32(unsafe.Sizeof(jfBPFRuleKey{})), uint32(unsafe.Sizeof(jfBPFRuleVal{})), 0},
			"jf_backends_map":     {ebpf.Array, 4, uint32(unsafe.Sizeof(jfBPFBackendVal{})), 0},
			"jf_iface_ip_map":     {ebpf.Hash, uint32(unsafe.Sizeof(jfBPFIfaceKey{})), uint32(unsafe.Sizeof(jfBPFIPAddr{})), 0},
			"jf_nat_fwd_map":      {ebpf.LRUHash, uint32(unsafe.Sizeof(jfBPFNatFwdKey{})), uint32(unsafe.Sizeof(jfBPFNatFwdVal{})), bpfFNoCommonLRU},
			"jf_nat_rev_map":      {ebpf.LRUHash, uint32(unsafe.Sizeof(jfBPFNatRevKey{})), uint32(unsafe.Sizeof(jfBPFNatRevVal{})), bpfFNoCommonLRU},
			"jf_local_ports_map":  {ebpf.Array, 4, 8, 0},
			"jf_active_ports_map": {ebpf.Array, 4, 8, 0},
			"jf_tx_devmap":        {ebpf.DevMapHash, 4, 4, 0},
			"jf_nat_config_map":   {ebpf.Array, 4, uint32(unsafe.Sizeof(jfBPFNatConfig{})), 0},
			"jf_rate_map":         {ebpf.Hash, 4, uint32(unsafe.Sizeof(jfBPFRateState{})), 0},
			"jf_stats_map":        {ebpf.PerCPUHash, 4, uint32(unsafe.Sizeof(jfBPFRuleStats{})), 0},
			"jf_lb_rr_map":        {ebpf.Hash, 4, 4, 0},
			"jf_sockhash_map":     {ebpf.SockHash, 8, 4, 0},
			"jf_sock_meta_map":    {ebpf.Hash, 8, uint32(unsafe.Sizeof(jfBPFSockMeta{})), 0},
		}
		for mapName, want := range expectedMaps {
			ms := spec.Maps[mapName]
			if ms == nil {
				t.Fatalf("arch=%s missing expected BPF map %q", arch, mapName)
			}
			if ms.Type != want.typ {
				t.Fatalf("arch=%s map=%s type=%v want=%v", arch, mapName, ms.Type, want.typ)
			}
			if ms.KeySize != want.keySize || ms.ValueSize != want.valueSize {
				t.Fatalf("arch=%s map=%s ABI mismatch: key=%d val=%d, Go struct key=%d val=%d",
					arch, mapName, ms.KeySize, ms.ValueSize, want.keySize, want.valueSize)
			}
			if want.wantFlags != 0 && (ms.Flags&want.wantFlags) != want.wantFlags {
				t.Fatalf("arch=%s map=%s flags=0x%x missing required flags 0x%x", arch, mapName, ms.Flags, want.wantFlags)
			}
		}
		if spec.Maps["jf_active_ports_map"].MaxEntries != jfBPFLocalPortWords {
			t.Fatalf("arch=%s jf_active_ports_map max_entries=%d want=%d",
				arch, spec.Maps["jf_active_ports_map"].MaxEntries, jfBPFLocalPortWords)
		}
	}
}

func TestJustForwardRootQdiscSelectionAndTxQueueCount(t *testing.T) {
	if got := selectInterfaceRootQdiscType(0); got != "fq" {
		t.Fatalf("selectInterfaceRootQdiscType(0) = %q, want fq", got)
	}
	if got := selectInterfaceRootQdiscType(1); got != "fq" {
		t.Fatalf("selectInterfaceRootQdiscType(1) = %q, want fq", got)
	}
	if got := selectInterfaceRootQdiscType(2); got != "mq" {
		t.Fatalf("selectInterfaceRootQdiscType(2) = %q, want mq", got)
	}
	if got := selectInterfaceRootQdiscType(16); got != "mq" {
		t.Fatalf("selectInterfaceRootQdiscType(16) = %q, want mq", got)
	}

	sysRoot := t.TempDir()
	mqDir := filepath.Join(sysRoot, "ens3f0", "queues")
	if err := os.MkdirAll(mqDir, 0755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		if err := os.Mkdir(filepath.Join(mqDir, fmt.Sprintf("tx-%d", i)), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(mqDir, fmt.Sprintf("rx-%d", i)), 0755); err != nil {
			t.Fatal(err)
		}
	}
	// Non-numeric tx-* entry must be ignored.
	if err := os.Mkdir(filepath.Join(mqDir, "tx-meta"), 0755); err != nil {
		t.Fatal(err)
	}

	if q := countInterfaceTxQueuesFromSysfs(sysRoot, "ens3f0", 1); q != 8 {
		t.Fatalf("expected sysfs tx queue count 8 (overriding netlink 1), got %d", q)
	}
	if q := selectInterfaceRootQdiscType(countInterfaceTxQueuesFromSysfs(sysRoot, "ens3f0", 1)); q != "mq" {
		t.Fatalf("expected mq for 8-queue NIC, got %q", q)
	}

	sqDir := filepath.Join(sysRoot, "eth1", "queues")
	if err := os.MkdirAll(filepath.Join(sqDir, "tx-0"), 0755); err != nil {
		t.Fatal(err)
	}
	if q := countInterfaceTxQueuesFromSysfs(sysRoot, "eth1", 4); q != 1 {
		t.Fatalf("expected sysfs single tx queue count 1, got %d", q)
	}
	if q := selectInterfaceRootQdiscType(countInterfaceTxQueuesFromSysfs(sysRoot, "eth1", 4)); q != "fq" {
		t.Fatalf("expected fq for 1-queue NIC, got %q", q)
	}

	// Missing sysfs falls back cleanly to netlink NumTxQueues (or 1 when <= 0).
	if q := countInterfaceTxQueuesFromSysfs(sysRoot, "eth_missing", 4); q != 4 {
		t.Fatalf("expected netlink fallback count 4, got %d", q)
	}
	if q := countInterfaceTxQueuesFromSysfs(sysRoot, "eth_missing", 0); q != 1 {
		t.Fatalf("expected minimum fallback count 1, got %d", q)
	}

	// Verify native XDP interface type filter skips veth (avoids peer veth_xdp_xmit -ENXIO drops).
	if supportsNativeXDPInterfaceType("veth") || supportsNativeXDPInterfaceType("VETH") {
		t.Fatal("expected veth excluded from native XDP attach")
	}
	if !supportsNativeXDPInterfaceType("device") || !supportsNativeXDPInterfaceType("bond") || !supportsNativeXDPInterfaceType("vlan") {
		t.Fatal("expected physical/bond/vlan interfaces allowed for native XDP attach")
	}
}

func TestJustForwardKernelVersionAndNATHelpers(t *testing.T) {
	cases := []struct {
		rel  string
		want bool
	}{
		{"5.10.0-28-amd64", true},
		{"5.14.0-427.el9.x86_64", true},
		{"5.15.0-119-generic", true},
		{"6.1.0-25-amd64", true},
		{"6.8.0-45-generic", true},
		{"6.12.1-amd64", true},
		{"5.9.16", false},
		{"5.4.0-190-generic", false},
		{"4.19.0-25-amd64", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := isKernelAtLeast510(tc.rel); got != tc.want {
			t.Fatalf("isKernelAtLeast510(%q) = %v, want %v", tc.rel, got, tc.want)
		}
	}

	// Verify 20-port NAT VPS listen ports are strictly excluded from FullNAT port allocation bitmap.
	natInbound := make([]int, 0, 20)
	for p := 56001; p <= 56020; p++ {
		natInbound = append(natInbound, p)
	}
	bm := buildLocalPortsBitmap(natInbound)
	for _, p := range natInbound {
		if (bm[uint16(p)>>6] & (1 << (uint16(p) & 63))) == 0 {
			t.Fatalf("expected NAT inbound port %d marked reserved in bitmap", p)
		}
	}
	if (bm[uint16(56021)>>6] & (1 << (uint16(56021) & 63))) != 0 {
		t.Fatalf("unexpected non-listening port 56021 marked reserved")
	}

	// Verify NAT pool env parsing.
	if s, l := parseNatPortRangeEnv(""); s != jfBPFDefaultNatPoolStart || l != jfBPFDefaultNatPoolLen {
		t.Fatalf("default nat range = (%d,%d)", s, l)
	}
	if s, l := parseNatPortRangeEnv("50000-54095"); s != 50000 || l != 4096 {
		t.Fatalf("custom nat range = (%d,%d), want (50000,4096)", s, l)
	}
	if s, l := parseNatPortRangeEnv("80-90"); s != jfBPFDefaultNatPoolStart || l != jfBPFDefaultNatPoolLen {
		t.Fatalf("invalid nat range should fall back to defaults, got (%d,%d)", s, l)
	}

	// Verify dual-NIC business interface filter.
	up := net.FlagUp
	if !isBusinessNetworkInterface("eth0", up, nil) || !isBusinessNetworkInterface("ens19", up, nil) {
		t.Fatal("expected physical NICs included")
	}
	if isBusinessNetworkInterface("lo", up|net.FlagLoopback, nil) || isBusinessNetworkInterface("docker0", up, nil) || isBusinessNetworkInterface("vethab12", up, nil) {
		t.Fatal("expected loopback and container virtual NICs excluded by default")
	}
	if !isBusinessNetworkInterface("wg0", up, map[string]bool{"wg0": true}) {
		t.Fatal("expected explicit InterfaceName included")
	}

	// Verify IPv4 & IPv6 binary encoding helpers.
	v4, fam4, ok4 := addrToJFIP(netip.MustParseAddr("10.88.0.2"))
	if !ok4 || fam4 != jfBPFAfInet || v4.V[0] == 0 || v4.V[1] != 0 {
		t.Fatalf("unexpected IPv4 encoding: %+v fam=%d ok=%v", v4, fam4, ok4)
	}
	v6, fam6, ok6 := addrToJFIP(netip.MustParseAddr("2001:db8::2"))
	if !ok6 || fam6 != jfBPFAfInet6 || v6.V[0] == 0 || v6.V[3] == 0 {
		t.Fatalf("unexpected IPv6 encoding: %+v fam=%d ok=%v", v6, fam6, ok6)
	}

	// Verify JustForward accounting family skips iptables/nftables chains yet still collects native traffic.
	if countingRuleModeForForwardType("justforward") != countingRuleNone {
		t.Fatalf("expected countingRuleNone for justforward")
	}
	if !shouldCollectRuleTraffic(localRuleState{RuleID: 88, Port: "24443", ForwardType: "justforward"}) {
		t.Fatalf("expected shouldCollectRuleTraffic(justforward) == true")
	}
	if justforwardRuleMark(88) != (jfBPFMarkPrefix | 88) {
		t.Fatalf("unexpected mark for rule 88: 0x%x", justforwardRuleMark(88))
	}
	if parseJustForwardBalanceStrategy("round_robin") != jfBPFLBRoundRobin ||
		parseJustForwardBalanceStrategy("roundrobin: 1, 1") != jfBPFLBRoundRobin ||
		parseJustForwardBalanceStrategy("random") != jfBPFLBRandom ||
		parseJustForwardBalanceStrategy("ip_hash") != jfBPFLBIPHash ||
		parseJustForwardBalanceStrategy("iphash: 1, 1") != jfBPFLBIPHash ||
		parseJustForwardBalanceStrategy("fallback") != jfBPFLBFallback ||
		parseJustForwardBalanceStrategy("ha: 1, 1") != jfBPFLBFallback {
		t.Fatal("parseJustForwardBalanceStrategy failed to normalize expected strategies")
	}
}

func TestJustForwardTunnelProbeListenerLifecycle(t *testing.T) {
	defer stopAllJustForwardTunnelProbes()

	// Find a free ephemeral port via temporary bind.
	tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate ephemeral port: %v", err)
	}
	port := tmpLn.Addr().(*net.TCPAddr).Port
	_ = tmpLn.Close()

	if err := ensureJustForwardTunnelProbeListener(port); err != nil {
		t.Fatalf("ensureJustForwardTunnelProbeListener(%d) failed: %v", port, err)
	}
	if !isJustForwardTunnelProbeListening(port) {
		t.Fatalf("expected probe port %d listening", port)
	}
	// Idempotent re-ensure must succeed without error.
	if err := ensureJustForwardTunnelProbeListener(port); err != nil {
		t.Fatalf("idempotent ensureJustForwardTunnelProbeListener failed: %v", err)
	}

	// Verify real TCP probe connectivity.
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("TCP dial to tunnel probe port %d failed: %v", port, err)
	}
	_ = conn.Close()

	// Verify real UDP echo connectivity.
	uconn, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("UDP dial to tunnel probe port %d failed: %v", port, err)
	}
	defer uconn.Close()
	_ = uconn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := uconn.Write([]byte("jf-probe")); err != nil {
		t.Fatalf("UDP write failed: %v", err)
	}
	buf := make([]byte, 32)
	n, err := uconn.Read(buf)
	if err != nil || string(buf[:n]) != "jf-probe" {
		t.Fatalf("UDP echo mismatch: n=%d got=%q err=%v", n, string(buf[:n]), err)
	}

	// Reconciling without port must close listener cleanly.
	reconcileJustForwardTunnelProbes(map[int]bool{})
	if isJustForwardTunnelProbeListening(port) {
		t.Fatalf("expected probe port %d closed after reconcile", port)
	}

	// Simulate unexpected fatal listener failure: registry must self-evict stale zombie entry so
	// isJustForwardTunnelProbeListening reports false and re-ensure cleanly re-binds the port.
	if err := ensureJustForwardTunnelProbeListener(port); err != nil {
		t.Fatalf("re-ensure probe port %d failed: %v", port, err)
	}
	jfTunnelProbes.mu.Lock()
	ep := jfTunnelProbes.endpoints[port]
	jfTunnelProbes.mu.Unlock()
	if ep == nil || ep.tcpLn == nil {
		t.Fatalf("expected active probe endpoint for port %d", port)
	}
	_ = ep.tcpLn.Close()
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && isJustForwardTunnelProbeListening(port) {
		time.Sleep(10 * time.Millisecond)
	}
	if isJustForwardTunnelProbeListening(port) {
		t.Fatalf("zombie tunnel probe endpoint remained registered after fatal listener close on port %d", port)
	}
	if err := ensureJustForwardTunnelProbeListener(port); err != nil {
		t.Fatalf("re-bind after fatal listener cleanup failed: %v", err)
	}
	conn2, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("TCP dial after probe recovery failed: %v", err)
	}
	_ = conn2.Close()
}

func TestJustForwardBackendSlotPoolNoWrapCollisionAndReuse(t *testing.T) {
	var pool jfBackendSlotPool
	pinned, ok := pool.alloc()
	if !ok || pinned != 0 {
		t.Fatalf("expected first slot start=0, got (%d, %v)", pinned, ok)
	}

	// Churn 5,000 temporary rules (> 65536/24 = 2730 wrap threshold): must reuse freed blocks and never collide with pinned.
	for i := 0; i < 5000; i++ {
		s, ok := pool.alloc()
		if !ok {
			t.Fatalf("unexpected pool exhaustion at churn iter %d", i)
		}
		if s == pinned {
			t.Fatalf("slot allocator collided with live pinned slot %d at iter %d", pinned, i)
		}
		pool.free(s)
		// Double-free must be a safe no-op.
		pool.free(s)
	}
	if pool.nextStart > 2*jfBPFMaxBackendsPerRule {
		t.Fatalf("expected O(1) slot reuse without unbounded high-water growth, nextStart=%d", pool.nextStart)
	}

	// Fill all remaining capacity (maxBlocks - 1) and verify strict non-wrapping exhaustion.
	maxBlocks := jfBPFMaxBackends / jfBPFMaxBackendsPerRule
	allocated := make([]uint32, 0, maxBlocks)
	allocated = append(allocated, pinned)
	seen := map[uint32]bool{pinned: true}
	for len(allocated) < maxBlocks {
		s, ok := pool.alloc()
		if !ok {
			t.Fatalf("expected %d total blocks, exhausted at %d", maxBlocks, len(allocated))
		}
		if seen[s] || s%jfBPFMaxBackendsPerRule != 0 || s+jfBPFMaxBackendsPerRule > jfBPFMaxBackends {
			t.Fatalf("invalid or duplicate slot start=%d", s)
		}
		seen[s] = true
		allocated = append(allocated, s)
	}
	if s, ok := pool.alloc(); ok {
		t.Fatalf("expected pool full error instead of wrapping to %d", s)
	}

	// Freeing one block makes it immediately reusable; freeing all resets high-water mark to 0.
	freed := allocated[1]
	pool.free(freed)
	reused, ok := pool.alloc()
	if !ok || reused != freed {
		t.Fatalf("expected freed slot %d reused, got (%d, %v)", freed, reused, ok)
	}
	for _, s := range allocated {
		pool.free(s)
	}
	if pool.nextStart != 0 || len(pool.freeStarts) != 0 || len(pool.inUse) != 0 {
		t.Fatalf("expected full pool compaction after freeing all slots: next=%d free=%d inUse=%d",
			pool.nextStart, len(pool.freeStarts), len(pool.inUse))
	}
}

func TestJustForwardProcNetStreamingPortParser(t *testing.T) {
	var tcpBuf strings.Builder
	tcpBuf.WriteString("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
	// 5,000 ESTABLISHED connections (state 01) must be ignored without large full-file allocation.
	for i := 0; i < 5000; i++ {
		fmt.Fprintf(&tcpBuf, "%4d: 0100007F:%04X 0100007F:01BB 01 00000000:00000000 00:00000000 00000000 0 0 %d\n", i, 10000+(i%50000), 1000+i)
	}
	// 3 LISTEN sockets (state 0A): ports 22 (0x0016), 443 (0x01BB), 54321 (0xD431), plus duplicate 443.
	tcpBuf.WriteString("5000: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 9001\n")
	tcpBuf.WriteString("5001: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 9002\n")
	tcpBuf.WriteString("5002: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 9003\n")
	tcpBuf.WriteString("5003: 00000000:D431 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 9004\n")

	udpRaw := "  sl  local_address rem_address   st tx_queue rx_queue\n" +
		"   0: 00000000:0035 00000000:0000 07 00000000:00000000\n" +
		"   1: 00000000:D431 00000000:0000 07 00000000:00000000\n"

	scratch := make([]byte, 64*1024)
	seen := map[int]bool{}
	var ports []int
	ports = parseProcNetListeningPortsReader(strings.NewReader(tcpBuf.String()), true, scratch, seen, ports)
	ports = parseProcNetListeningPortsReader(strings.NewReader(udpRaw), false, scratch, seen, ports)

	if len(ports) != 4 || !seen[22] || !seen[443] || !seen[54321] || !seen[53] {
		t.Fatalf("unexpected parsed listening ports: %v", ports)
	}
}

func TestJustForwardTrafficSnapshotSingleRPCAndCompositeEpoch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell mock dataplane requires unix")
	}
	dir := t.TempDir()
	countFile := filepath.Join(dir, "snapshot_rpc_count")
	mockDP := filepath.Join(dir, "mock-dp.sh")
	script := fmt.Sprintf(`#!/bin/sh
while IFS= read -r line; do
  id=$(printf '%%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  [ -z "$id" ] && id=1
  case "$line" in
    *'"op":"snapshot"'*)
      printf 'x\n' >> %q
      printf '{"type":"stats","id":%%s,"ok":true,"guards":[{"ruleId":77,"port":18081,"protocol":"tcp","tcpReady":true,"in":300,"out":600,"conns":3,"epoch":"dp-ep-guard"},{"ruleId":88,"port":24443,"protocol":"tcp","tcpReady":true,"in":1200,"out":2400,"conns":5,"epoch":"dp-ep-jf-1"}]}\n' "$id"
      ;;
    *)
      printf '{"type":"ack","id":%%s,"ok":true}\n' "$id"
      ;;
  esac
done
`, countFile)
	if err := os.WriteFile(mockDP, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	prevDP := rustDataplane
	dp := &rustDataplaneClient{
		binaryPath:  mockDP,
		pending:     map[uint64]chan rustDataplaneMessage{},
		activeRules: map[string]guardRule{},
	}
	dp.enabled.Store(true)
	rustDataplane = dp
	t.Cleanup(func() {
		dp.stop()
		rustDataplane = prevDP
	})
	if _, _, err := dp.call("ping", nil, true); err != nil {
		t.Fatalf("mock dataplane ping failed: %v", err)
	}

	states := []localRuleState{
		{RuleID: 77, Port: "18081", Protocol: "tcp", ForwardType: "guard"},
		{RuleID: 88, Port: "24443", Protocol: "both", ForwardType: "justforward"},
	}

	// guardNativeTrafficSnapshot must only return guard rules (never bleed justforward entries under guard source).
	gOnly := guardNativeTrafficSnapshot(states)
	if _, leaked := gOnly["24443"]; leaked {
		t.Fatalf("guardNativeTrafficSnapshot leaked justforward rule 24443 under wrong source: %+v", gOnly["24443"])
	}
	if gOnly["18081"].counters.In != 300 {
		t.Fatalf("expected guard rule 18081 in=300, got %+v", gOnly["18081"])
	}

	// collectNativeTrafficSamples must issue at most ONE snapshot RPC even when guard & justforward rules coexist.
	_ = os.Remove(countFile)
	all := collectNativeTrafficSamples(states)
	rawCnt, err := os.ReadFile(countFile)
	if err != nil {
		t.Fatalf("read snapshot rpc counter: %v", err)
	}
	rpcCount := strings.Count(string(rawCnt), "x")
	if rpcCount != 1 {
		t.Fatalf("expected exactly 1 rustDataplane snapshot RPC for mixed guard+justforward rules, got %d", rpcCount)
	}
	if all["18081"].source != trafficSourceGuardNative || all["18081"].counters.In != 300 {
		t.Fatalf("unexpected guard sample: %+v", all["18081"])
	}
	if all["24443"].source != trafficSourceJustForwardNative || all["24443"].counters.In != 1200 {
		t.Fatalf("unexpected justforward sample: %+v", all["24443"])
	}

	// Verify composite epoch preserves pure-BPF epoch when no dataplane sample is present,
	// and rotates whenever Rust dataplane restarts so traffic billing deltas are never dropped.
	pureBPF := mergeJustForwardTrafficSample("bpf-epoch-A", 100, 200, nativeTrafficSample{}, false)
	if pureBPF.epoch != "bpf-epoch-A" || pureBPF.counters.In != 100 || pureBPF.counters.Out != 200 {
		t.Fatalf("pure BPF merge mismatch: %+v", pureBPF)
	}
	beforeRestart := mergeJustForwardTrafficSample("bpf-epoch-A", 100, 200, nativeTrafficSample{
		counters: trafficCounters{In: 500, Out: 700, Connections: 4},
		epoch:    "dp-epoch-1",
	}, true)
	afterRestart := mergeJustForwardTrafficSample("bpf-epoch-A", 100, 200, nativeTrafficSample{
		counters: trafficCounters{In: 50, Out: 60, Connections: 1},
		epoch:    "dp-epoch-2",
	}, true)
	if beforeRestart.counters.In != 600 || beforeRestart.counters.Out != 900 || beforeRestart.counters.Connections != 4 {
		t.Fatalf("combined BPF+DP counters mismatch: %+v", beforeRestart)
	}
	if beforeRestart.epoch == "bpf-epoch-A" || beforeRestart.epoch == afterRestart.epoch {
		t.Fatalf("composite epoch must track Rust dataplane restarts: before=%q after=%q", beforeRestart.epoch, afterRestart.epoch)
	}
}

func TestJustForwardSockmapGuardCoexistenceAndFirewall(t *testing.T) {
	// 1. Verify isJustForwardSockmapAction distinguishes sockmap vs tc_l4.
	sockmapAct := action{
		Op: "apply", RuleID: 501, ForwardType: "justforward", Protocol: "both", SourcePort: 24443,
		PortForward: &PortForwardSpec{RuleID: 501, Tool: "justforward", JustForwardTCPMode: "sockmap", Protocol: "both", ListenPort: 24443, TargetHost: "198.51.100.10", TargetPort: 34443},
	}
	tcAct := action{
		Op: "apply", RuleID: 502, ForwardType: "justforward", Protocol: "both", SourcePort: 24444,
		PortForward: &PortForwardSpec{RuleID: 502, Tool: "justforward", JustForwardTCPMode: "tc_l4", Protocol: "both", ListenPort: 24444, TargetHost: "198.51.100.10", TargetPort: 34444},
	}
	if !isJustForwardSockmapAction(sockmapAct) {
		t.Fatal("expected sockmapAct to be recognized as JustForward sockmap action")
	}
	if isJustForwardSockmapAction(tcAct) {
		t.Fatal("expected tc_l4 action NOT to be recognized as JustForward sockmap action")
	}

	// 2. Verify stopObsoleteProtocolGuardsBeforeActions keeps a wanted justforward_sockmap guard alive
	//    when the companion forwardType="justforward" (justforwardTcpMode="sockmap") apply action is present.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dummy sockmap port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	sockmapAct.SourcePort = port
	sockmapAct.PortForward.ListenPort = port

	gRule := guardRule{
		RuleID: 501, ListenPort: port, TargetIP: "198.51.100.10", TargetPort: 34443,
		BackendPort: 0, BackendForwardType: "justforward", Protocol: "tcp",
		EngineMode: "justforward_sockmap", Policy: protocolPolicy{BlockHTTP: true},
	}
	srv := &protocolGuardServer{rule: gRule, tcpLn: ln, done: make(chan struct{})}
	id := guardID(gRule)
	protocolGuardMu.Lock()
	protocolGuards[id] = srv
	protocolGuardMu.Unlock()
	t.Cleanup(func() {
		stopProtocolGuard(id)
	})

	stopObsoleteProtocolGuardsBeforeActions([]guardRule{gRule}, []action{sockmapAct})
	protocolGuardMu.Lock()
	stillAlive := protocolGuards[id] == srv && !isChannelClosed(srv.done)
	protocolGuardMu.Unlock()
	if !stillAlive {
		t.Fatal("stopObsoleteProtocolGuardsBeforeActions killed active justforward_sockmap guard when companion justforward sockmap action was present")
	}

	// Switching the same rule back to tc_l4 (without wanting a guard) MUST stop the old sockmap guard.
	tcSwitch := tcAct
	tcSwitch.RuleID = 501
	tcSwitch.SourcePort = port
	tcSwitch.PortForward.RuleID = 501
	tcSwitch.PortForward.ListenPort = port
	stopObsoleteProtocolGuardsBeforeActions(nil, []action{tcSwitch})
	protocolGuardMu.Lock()
	stopped := protocolGuards[id] == nil
	protocolGuardMu.Unlock()
	if !stopped {
		t.Fatal("expected sockmap guard to stop when rule switched to tc_l4 with no wanted guard")
	}

	// 3. Verify XDP defaults to opt-in (false) unless JUSTFORWARD_ENABLE_XDP=1.
	t.Setenv("JUSTFORWARD_ENABLE_XDP", "")
	if justforwardXDPEnabled() {
		t.Fatal("expected JUSTFORWARD_ENABLE_XDP to default to false for safe cloud VPS compatibility")
	}
	t.Setenv("JUSTFORWARD_ENABLE_XDP", "1")
	if !justforwardXDPEnabled() {
		t.Fatal("expected JUSTFORWARD_ENABLE_XDP=1 to enable XDP")
	}

	// 4. Verify collectManagedHostFirewallPorts opens JustForward probe & rule ports.
	pProbe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc probe port: %v", err)
	}
	probePort := pProbe.Addr().(*net.TCPAddr).Port
	_ = pProbe.Close()
	if err := ensureJustForwardTunnelProbeListener(probePort); err != nil {
		t.Fatalf("ensureJustForwardTunnelProbeListener(%d): %v", probePort, err)
	}
	t.Cleanup(func() { stopJustForwardTunnelProbeListener(probePort) })
	fwPorts, _ := collectManagedHostFirewallPorts()
	foundProbe := false
	for _, fp := range fwPorts {
		if fp.Port == probePort && fp.Proto == "tcp" {
			foundProbe = true
			break
		}
	}
	if !foundProbe {
		t.Fatalf("expected collectManagedHostFirewallPorts to include justforward-tunnel-probe port %d, got %+v", probePort, fwPorts)
	}

	// 5. Verify actionCommandSignature changes when JustForwardTCPMode flips (tc_l4 <-> sockmap).
	actTC := action{
		Op: "apply", RuleID: 888, SourcePort: 28888, ForwardType: "justforward", Protocol: "both",
		TargetIP: "198.51.100.5", TargetPort: 8388,
		PortForward: &PortForwardSpec{
			RuleID: 888, Tool: "justforward", JustForwardTCPMode: "tc_l4",
			Protocol: "both", ListenPort: 28888, TargetHost: "198.51.100.5", TargetPort: 8388,
		},
	}
	actSock := actTC
	pfSock := *actTC.PortForward
	pfSock.JustForwardTCPMode = "sockmap"
	actSock.PortForward = &pfSock
	if actionCommandSignature(actTC) == actionCommandSignature(actSock) {
		t.Fatal("actionCommandSignature must distinguish tc_l4 vs sockmap JustForwardTCPMode")
	}

	// 6. Verify prepareDesiredActionJobsWithOwnerResolver orders gost-runtime-sync & realm-tunnel-sync
	//    BEFORE justforward / justforward-tunnel-probe on tunnel engine switches (zero port bind race).
	gostSyncJob := actionJob{
		action: action{Op: "apply", StatusType: "runtime", ForwardType: "gost-runtime-sync"},
		done:   make(chan struct{}),
	}
	realmSyncJob := actionJob{
		action: action{Op: "apply", StatusType: "runtime", ForwardType: "realm-tunnel-sync"},
		done:   make(chan struct{}),
	}
	jfProbeJob := actionJob{
		action: action{Op: "apply", StatusType: "tunnel", TunnelID: 12, SourcePort: 24000, ForwardType: "justforward-tunnel-probe", Protocol: "both"},
		done:   make(chan struct{}),
	}
	jfExitJob := actionJob{
		action: action{Op: "apply", RuleID: jfExitRuleIDBit | 12, TunnelID: 12, SourcePort: 24001, ForwardType: "justforward", Protocol: "both"},
		done:   make(chan struct{}),
	}
	ordered := prepareDesiredActionJobsWithOwnerResolver(
		[]actionJob{jfProbeJob, jfExitJob, gostSyncJob, realmSyncJob},
		func(a action) string {
			if a.ForwardType == "justforward-tunnel-probe" {
				return "gost-tunnel-exit"
			}
			return ""
		},
	)
	var gotProbe, gotExit *actionJob
	for i := range ordered {
		switch ordered[i].action.ForwardType {
		case "justforward-tunnel-probe":
			gotProbe = &ordered[i]
		case "justforward":
			gotExit = &ordered[i]
		}
	}
	if gotProbe == nil || len(gotProbe.prerequisites) < 2 {
		t.Fatalf("expected justforward-tunnel-probe to depend on both gost-runtime-sync and realm-tunnel-sync, got %+v", gotProbe)
	}
	if gotExit == nil || len(gotExit.prerequisites) < 1 {
		t.Fatalf("expected justforward exit rule to depend on realm-tunnel-sync, got %+v", gotExit)
	}

	// 7. Verify reconcileJustForwardTunnelProbes reports whether stale probes were removed.
	if reconcileJustForwardTunnelProbes(map[int]bool{probePort: true}) {
		t.Fatal("expected reconcileJustForwardTunnelProbes to return false when desired port matches active probe")
	}
	if !reconcileJustForwardTunnelProbes(map[int]bool{}) {
		t.Fatal("expected reconcileJustForwardTunnelProbes to return true when stale probe is removed")
	}
	if isJustForwardTunnelProbeListening(probePort) {
		t.Fatalf("expected probe port %d stopped after reconcile", probePort)
	}
}
