package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

func assertBTFStructABI(t *testing.T, arch string, types *btf.Spec, cName string, goSize uintptr, fields map[string]uintptr) {
	t.Helper()
	var st *btf.Struct
	tMust(t, types.TypeByName(cName, &st))
	tAssert(t, st.Size == uint32(goSize), "arch=%s struct %s BTF size=%d != Go size=%d", arch, cName, st.Size, goSize)
	seen := make(map[string]uint32, len(st.Members))
	for _, m := range st.Members {
		tAssert(t, m.Offset%8 == 0, "arch=%s struct %s.%s non-byte-aligned bit offset %d", arch, cName, m.Name, m.Offset)
		seen[m.Name] = m.Offset.Bytes()
	}
	for fName, wantOff := range fields {
		gotOff, ok := seen[fName]
		tAssert(t, ok && gotOff == uint32(wantOff), "arch=%s struct %s.%s BTF ok=%v offset=%d != Go %d", arch, cName, fName, ok, gotOff, wantOff)
	}
	tAssert(t, len(st.Members) == len(fields), "arch=%s struct %s BTF members=%d != %d", arch, cName, len(st.Members), len(fields))
}

func TestEmbeddedJustForwardBPFSpecAndABIPairing(t *testing.T) {
	const bpfFNoCommonLRU uint32 = 1 << 1
	tAssert(t, jfBPFRuleFlagRateLimited == 1<<4, "jfBPFRuleFlagRateLimited=%d", jfBPFRuleFlagRateLimited)
	tAssert(t, unsafe.Sizeof(jfBPFNatFwdVal{})%8 == 0 && unsafe.Sizeof(jfBPFNatRevVal{})%8 == 0, "NAT values not 8-byte aligned")

	var (
		ipAddr   jfBPFIPAddr
		ruleKey  jfBPFRuleKey
		ruleVal  jfBPFRuleVal
		beVal    jfBPFBackendVal
		ifaceKey jfBPFIfaceKey
		natCfg   jfBPFNatConfig
		rateSt   jfBPFRateState
		statsVal jfBPFRuleStats
		sockMeta jfBPFSockMeta
		fwdKey   jfBPFNatFwdKey
		fwdVal   jfBPFNatFwdVal
		revKey   jfBPFNatRevKey
		revVal   jfBPFNatRevVal
	)
	abiChecks := []struct {
		cName  string
		goSize uintptr
		fields map[string]uintptr
	}{
		{"jf_ip_addr", unsafe.Sizeof(ipAddr), map[string]uintptr{"v": unsafe.Offsetof(ipAddr.V)}},
		{"jf_rule_key", unsafe.Sizeof(ruleKey), map[string]uintptr{"proto": unsafe.Offsetof(ruleKey.Proto), "family": unsafe.Offsetof(ruleKey.Family), "listen_port": unsafe.Offsetof(ruleKey.ListenPort), "bind_ip": unsafe.Offsetof(ruleKey.BindIP)}},
		{"jf_rule_val", unsafe.Sizeof(ruleVal), map[string]uintptr{"rule_id": unsafe.Offsetof(ruleVal.RuleID), "backend_start": unsafe.Offsetof(ruleVal.BackendStart), "backend_count": unsafe.Offsetof(ruleVal.BackendCount), "flags": unsafe.Offsetof(ruleVal.Flags), "egress_ifindex": unsafe.Offsetof(ruleVal.EgressIfindex), "generation": unsafe.Offsetof(ruleVal.Generation), "lb_strategy": unsafe.Offsetof(ruleVal.LBStrategy), "pad": unsafe.Offsetof(ruleVal.Pad), "total_weight": unsafe.Offsetof(ruleVal.TotalWeight), "snat_ip": unsafe.Offsetof(ruleVal.SnatIP)}},
		{"jf_backend_val", unsafe.Sizeof(beVal), map[string]uintptr{"family": unsafe.Offsetof(beVal.Family), "healthy": unsafe.Offsetof(beVal.Healthy), "port": unsafe.Offsetof(beVal.Port), "weight": unsafe.Offsetof(beVal.Weight), "ip": unsafe.Offsetof(beVal.IP), "snat_ip": unsafe.Offsetof(beVal.SnatIP)}},
		{"jf_iface_key", unsafe.Sizeof(ifaceKey), map[string]uintptr{"ifindex": unsafe.Offsetof(ifaceKey.Ifindex), "family": unsafe.Offsetof(ifaceKey.Family)}},
		{"jf_nat_config", unsafe.Sizeof(natCfg), map[string]uintptr{"pool_start": unsafe.Offsetof(natCfg.PoolStart), "pool_len": unsafe.Offsetof(natCfg.PoolLen)}},
		{"jf_rate_state", unsafe.Sizeof(rateSt), map[string]uintptr{"lock": unsafe.Offsetof(rateSt.LockVal), "pad": unsafe.Offsetof(rateSt.Pad), "bps_out": unsafe.Offsetof(rateSt.BpsOut), "bps_in": unsafe.Offsetof(rateSt.BpsIn), "horizon_ns": unsafe.Offsetof(rateSt.HorizonNs), "last_tstamp_out": unsafe.Offsetof(rateSt.LastTstampOut), "last_tstamp_in": unsafe.Offsetof(rateSt.LastTstampIn)}},
		{"jf_rule_stats", unsafe.Sizeof(statsVal), map[string]uintptr{"rx_bytes": unsafe.Offsetof(statsVal.RxBytes), "tx_bytes": unsafe.Offsetof(statsVal.TxBytes), "rx_packets": unsafe.Offsetof(statsVal.RxPackets), "tx_packets": unsafe.Offsetof(statsVal.TxPackets)}},
		{"jf_sock_meta", unsafe.Sizeof(sockMeta), map[string]uintptr{"peer_key": unsafe.Offsetof(sockMeta.PeerKey), "rule_id": unsafe.Offsetof(sockMeta.RuleID), "direction": unsafe.Offsetof(sockMeta.Direction)}},
		{"jf_nat_fwd_key", unsafe.Sizeof(fwdKey), map[string]uintptr{"proto": unsafe.Offsetof(fwdKey.Proto), "family": unsafe.Offsetof(fwdKey.Family), "src_port": unsafe.Offsetof(fwdKey.SrcPort), "dst_port": unsafe.Offsetof(fwdKey.DstPort), "pad": unsafe.Offsetof(fwdKey.Pad), "src_ip": unsafe.Offsetof(fwdKey.SrcIP), "dst_ip": unsafe.Offsetof(fwdKey.DstIP)}},
		{"jf_nat_fwd_val", unsafe.Sizeof(fwdVal), map[string]uintptr{"rule_id": unsafe.Offsetof(fwdVal.RuleID), "generation": unsafe.Offsetof(fwdVal.Generation), "egress_ifindex": unsafe.Offsetof(fwdVal.EgressIfindex), "fib_out_ifindex": unsafe.Offsetof(fwdVal.FibOutIfindex), "backend_port": unsafe.Offsetof(fwdVal.BackendPort), "snat_port": unsafe.Offsetof(fwdVal.SnatPort), "tcp_state": unsafe.Offsetof(fwdVal.TCPState), "rate_limited": unsafe.Offsetof(fwdVal.RateLimited), "fib_valid": unsafe.Offsetof(fwdVal.FibValid), "pad": unsafe.Offsetof(fwdVal.Pad), "last_seen_ns": unsafe.Offsetof(fwdVal.LastSeenNs), "fib_ts_ns": unsafe.Offsetof(fwdVal.FibTsNs), "rev_touch_ns": unsafe.Offsetof(fwdVal.RevTouchNs), "backend_ip": unsafe.Offsetof(fwdVal.BackendIP), "snat_ip": unsafe.Offsetof(fwdVal.SnatIP), "fib_macs": unsafe.Offsetof(fwdVal.FibMacs), "backend_slot": unsafe.Offsetof(fwdVal.BackendSlot)}},
		{"jf_nat_rev_key", unsafe.Sizeof(revKey), map[string]uintptr{"proto": unsafe.Offsetof(revKey.Proto), "family": unsafe.Offsetof(revKey.Family), "backend_port": unsafe.Offsetof(revKey.BackendPort), "snat_port": unsafe.Offsetof(revKey.SnatPort), "pad": unsafe.Offsetof(revKey.Pad), "backend_ip": unsafe.Offsetof(revKey.BackendIP), "snat_ip": unsafe.Offsetof(revKey.SnatIP)}},
		{"jf_nat_rev_val", unsafe.Sizeof(revVal), map[string]uintptr{"rule_id": unsafe.Offsetof(revVal.RuleID), "ingress_ifindex": unsafe.Offsetof(revVal.IngressIfindex), "fib_out_ifindex": unsafe.Offsetof(revVal.FibOutIfindex), "client_port": unsafe.Offsetof(revVal.ClientPort), "orig_dst_port": unsafe.Offsetof(revVal.OrigDstPort), "tcp_state": unsafe.Offsetof(revVal.TCPState), "rate_limited": unsafe.Offsetof(revVal.RateLimited), "fib_valid": unsafe.Offsetof(revVal.FibValid), "pad": unsafe.Offsetof(revVal.Pad), "generation": unsafe.Offsetof(revVal.Generation), "last_seen_ns": unsafe.Offsetof(revVal.LastSeenNs), "fib_ts_ns": unsafe.Offsetof(revVal.FibTsNs), "client_ip": unsafe.Offsetof(revVal.ClientIP), "orig_dst_ip": unsafe.Offsetof(revVal.OrigDstIP), "fib_macs": unsafe.Offsetof(revVal.FibMacs), "pad2": unsafe.Offsetof(revVal.Pad2)}},
	}
	expectedProgs := map[string]ebpf.ProgramType{"jf_tc_ingress": ebpf.SchedCLS, "jf_tc_egress": ebpf.SchedCLS, "jf_sockmap_parser": ebpf.SkSKB, "jf_sockmap_verdict": ebpf.SkSKB, "jf_xdp_udp_ingress": ebpf.XDP}
	expectedMaps := map[string]struct {
		typ                       ebpf.MapType
		keySize, valueSize, flags uint32
	}{
		"jf_rules_map":    {ebpf.Hash, uint32(unsafe.Sizeof(ruleKey)), uint32(unsafe.Sizeof(ruleVal)), 0},
		"jf_backends_map": {ebpf.Array, 4, uint32(unsafe.Sizeof(beVal)), 0}, "jf_iface_ip_map": {ebpf.Hash, uint32(unsafe.Sizeof(ifaceKey)), uint32(unsafe.Sizeof(ipAddr)), 0},
		"jf_nat_fwd_map": {ebpf.LRUHash, uint32(unsafe.Sizeof(fwdKey)), uint32(unsafe.Sizeof(fwdVal)), bpfFNoCommonLRU}, "jf_nat_rev_map": {ebpf.LRUHash, uint32(unsafe.Sizeof(revKey)), uint32(unsafe.Sizeof(revVal)), bpfFNoCommonLRU},
		"jf_local_ports_map": {ebpf.Array, 4, 8, 0}, "jf_active_ports_map": {ebpf.Array, 4, 8, 0}, "jf_tx_devmap": {ebpf.DevMapHash, 4, 4, 0},
		"jf_nat_config_map": {ebpf.Array, 4, uint32(unsafe.Sizeof(natCfg)), 0}, "jf_rate_map": {ebpf.Hash, 4, uint32(unsafe.Sizeof(rateSt)), 0},
		"jf_stats_map": {ebpf.PerCPUHash, 4, uint32(unsafe.Sizeof(statsVal)), 0}, "jf_lb_rr_map": {ebpf.Hash, 4, 4, 0}, "jf_rule_gen_map": {ebpf.Hash, 4, 4, 0},
		"jf_sockhash_map": {ebpf.SockHash, 8, 4, 0}, "jf_sock_meta_map": {ebpf.Hash, 8, uint32(unsafe.Sizeof(sockMeta)), 0},
	}

	for _, arch := range [2]string{"amd64", "arm64"} {
		spec, err := loadJustForwardCollectionSpec(arch)
		tMust(t, err)
		tAssert(t, spec.Types != nil, "arch=%s missing BTF", arch)
		for _, chk := range abiChecks {
			assertBTFStructABI(t, arch, spec.Types, chk.cName, chk.goSize, chk.fields)
		}
		for name, wantType := range expectedProgs {
			ps := spec.Programs[name]
			tAssert(t, ps != nil && ps.Type == wantType, "arch=%s prog=%s mismatch", arch, name)
		}
		for name, want := range expectedMaps {
			ms := spec.Maps[name]
			tAssert(t, ms != nil && ms.Type == want.typ && ms.KeySize == want.keySize && ms.ValueSize == want.valueSize && (ms.Flags&want.flags) == want.flags, "arch=%s map=%s ABI mismatch", arch, name)
		}
		tAssert(t, spec.Maps["jf_active_ports_map"].MaxEntries == jfBPFLocalPortWords, "arch=%s active_ports max_entries", arch)
	}
}

func TestJustForwardRootQdiscSelectionAndTxQueueCount(t *testing.T) {
	tAssert(t, selectInterfaceRootQdiscType(0) == "fq" && selectInterfaceRootQdiscType(1) == "fq" && selectInterfaceRootQdiscType(2) == "mq" && selectInterfaceRootQdiscType(16) == "mq", "root qdisc selection")
	sysRoot := t.TempDir()
	mqDir := filepath.Join(sysRoot, "ens3f0", "queues")
	for i := range 8 {
		tMust(t, os.MkdirAll(filepath.Join(mqDir, fmt.Sprintf("tx-%d", i)), 0755))
		tMust(t, os.MkdirAll(filepath.Join(mqDir, fmt.Sprintf("rx-%d", i)), 0755))
	}
	tMust(t, os.MkdirAll(filepath.Join(mqDir, "tx-meta"), 0755))
	tAssert(t, countInterfaceTxQueuesFromSysfs(sysRoot, "ens3f0", 1) == 8 && selectInterfaceRootQdiscType(8) == "mq", "8-queue sysfs")
	tMust(t, os.MkdirAll(filepath.Join(sysRoot, "eth1", "queues", "tx-0"), 0755))
	tAssert(t, countInterfaceTxQueuesFromSysfs(sysRoot, "eth1", 4) == 1 && countInterfaceTxQueuesFromSysfs(sysRoot, "eth_missing", 4) == 4 && countInterfaceTxQueuesFromSysfs(sysRoot, "eth_missing", 0) == 1, "sysfs fallback")
	tAssert(t, !supportsNativeXDPInterfaceType("veth") && !supportsNativeXDPInterfaceType("VETH") && supportsNativeXDPInterfaceType("device") && supportsNativeXDPInterfaceType("bond") && supportsNativeXDPInterfaceType("vlan"), "XDP iface filter")
}

func TestJustForwardKernelVersionAndNATHelpers(t *testing.T) {
	for _, tc := range []struct {
		rel  string
		want bool
	}{
		{"5.10.0-28-amd64", true}, {"5.14.0-427.el9.x86_64", true}, {"5.15.0-119-generic", true},
		{"6.1.0-25-amd64", true}, {"6.8.0-45-generic", true}, {"6.12.1-amd64", true},
		{"5.9.16", false}, {"5.4.0-190-generic", false}, {"4.19.0-25-amd64", false}, {"", false},
	} {
		tAssert(t, isKernelAtLeast510(tc.rel) == tc.want, "isKernelAtLeast510(%q)", tc.rel)
	}

	natInbound := make([]int, 20)
	for i := range natInbound {
		natInbound[i] = 56001 + i
	}
	bm := buildLocalPortsBitmap(natInbound)
	for _, p := range natInbound {
		tAssert(t, bm[uint16(p)>>6]&(1<<(uint16(p)&63)) != 0, "port %d missing in bitmap", p)
	}
	tAssert(t, bm[uint16(56021)>>6]&(1<<(uint16(56021)&63)) == 0, "port 56021 unexpected in bitmap")

	s1, l1 := parseNatPortRangeEnv("")
	s2, l2 := parseNatPortRangeEnv("50000-54095")
	s3, l3 := parseNatPortRangeEnv("80-90")
	tAssert(t, s1 == jfBPFDefaultNatPoolStart && l1 == jfBPFDefaultNatPoolLen && s2 == 50000 && l2 == 4096 && s3 == jfBPFDefaultNatPoolStart && l3 == jfBPFDefaultNatPoolLen, "nat range env")

	up := net.FlagUp
	tAssert(t, isBusinessNetworkInterface("eth0", up, nil) && isBusinessNetworkInterface("ens19", up, nil) && !isBusinessNetworkInterface("lo", up|net.FlagLoopback, nil) && !isBusinessNetworkInterface("docker0", up, nil) && !isBusinessNetworkInterface("vethab12", up, nil) && isBusinessNetworkInterface("wg0", up, map[string]bool{"wg0": true}), "business iface filter")

	v4, fam4, ok4 := addrToJFIP(netip.MustParseAddr("10.88.0.2"))
	v6, fam6, ok6 := addrToJFIP(netip.MustParseAddr("2001:db8::2"))
	tAssert(t, ok4 && fam4 == jfBPFAfInet && v4.V[0] != 0 && v4.V[1] == 0 && ok6 && fam6 == jfBPFAfInet6 && v6.V[0] != 0 && v6.V[3] != 0, "addrToJFIP")
	tAssert(t, countingRuleModeForForwardType("justforward") == countingRuleNone && shouldCollectRuleTraffic(localRuleState{RuleID: 88, Port: "24443", ForwardType: "justforward"}) && justforwardRuleMark(88) == (jfBPFMarkPrefix|88), "jf accounting/mark")
	tAssert(t, parseJustForwardBalanceStrategy("round_robin") == jfBPFLBRoundRobin && parseJustForwardBalanceStrategy("roundrobin: 1, 1") == jfBPFLBRoundRobin && parseJustForwardBalanceStrategy("random") == jfBPFLBRandom && parseJustForwardBalanceStrategy("ip_hash") == jfBPFLBIPHash && parseJustForwardBalanceStrategy("iphash: 1, 1") == jfBPFLBIPHash && parseJustForwardBalanceStrategy("fallback") == jfBPFLBFallback && parseJustForwardBalanceStrategy("ha: 1, 1") == jfBPFLBFallback, "balance strategy")
}

func TestJustForwardTunnelProbeListenerLifecycle(t *testing.T) {
	defer stopAllJustForwardTunnelProbes()
	port := pickFreePort(t, "tcp")
	tMust(t, ensureJustForwardTunnelProbeListener(port))
	tAssert(t, isJustForwardTunnelProbeListening(port), "expected probe listening")
	tMust(t, ensureJustForwardTunnelProbeListener(port))

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	tMust(t, err)
	_ = conn.Close()

	uconn, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	tMust(t, err)
	defer uconn.Close()
	_ = uconn.SetDeadline(time.Now().Add(2 * time.Second))
	_, err = uconn.Write([]byte("jf-probe"))
	tMust(t, err)
	buf := make([]byte, 32)
	n, err := uconn.Read(buf)
	tAssert(t, err == nil && string(buf[:n]) == "jf-probe", "UDP echo: %q err=%v", buf[:n], err)

	reconcileJustForwardTunnelProbes(map[int]bool{})
	tAssert(t, !isJustForwardTunnelProbeListening(port), "expected probe closed")

	tMust(t, ensureJustForwardTunnelProbeListener(port))
	jfTunnelProbes.mu.Lock()
	ep := jfTunnelProbes.endpoints[port]
	jfTunnelProbes.mu.Unlock()
	tAssert(t, ep != nil && ep.tcpLn != nil, "missing endpoint")
	_ = ep.tcpLn.Close()
	for dl := time.Now().Add(500 * time.Millisecond); time.Now().Before(dl) && isJustForwardTunnelProbeListening(port); {
		time.Sleep(10 * time.Millisecond)
	}
	tAssert(t, !isJustForwardTunnelProbeListening(port), "zombie probe endpoint remained")
	tMust(t, ensureJustForwardTunnelProbeListener(port))
	conn2, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	tMust(t, err)
	_ = conn2.Close()
}

func TestJustForwardBackendSlotPoolNoWrapCollisionAndReuse(t *testing.T) {
	var pool jfBackendSlotPool
	pinned, ok := pool.alloc()
	tAssert(t, ok && pinned == 0, "first slot=%d ok=%v", pinned, ok)
	for i := range 5000 {
		s, ok := pool.alloc()
		tAssert(t, ok && s != pinned, "churn iter %d: s=%d ok=%v", i, s, ok)
		pool.free(s)
		pool.free(s)
	}
	tAssert(t, pool.nextStart <= 2*jfBPFMaxBackendsPerRule, "unbounded nextStart=%d", pool.nextStart)
	maxBlocks := jfBPFMaxBackends / jfBPFMaxBackendsPerRule
	allocated, seen := []uint32{pinned}, map[uint32]bool{pinned: true}
	for len(allocated) < maxBlocks {
		s, ok := pool.alloc()
		tAssert(t, ok && !seen[s] && s%jfBPFMaxBackendsPerRule == 0 && s+jfBPFMaxBackendsPerRule <= jfBPFMaxBackends, "slot=%d ok=%v", s, ok)
		seen[s], allocated = true, append(allocated, s)
	}
	_, ok = pool.alloc()
	tAssert(t, !ok, "expected pool full")
	freed := allocated[1]
	pool.free(freed)
	reused, ok := pool.alloc()
	tAssert(t, ok && reused == freed, "expected reused=%d got %d", freed, reused)
	for _, s := range allocated {
		pool.free(s)
	}
	tAssert(t, pool.nextStart == 0 && len(pool.freeStarts) == 0 && len(pool.inUse) == 0, "compaction failed")
}

func TestJustForwardProcNetStreamingPortParser(t *testing.T) {
	var tcpBuf strings.Builder
	tcpBuf.WriteString("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
	for i := range 5000 {
		fmt.Fprintf(&tcpBuf, "%4d: 0100007F:%04X 0100007F:01BB 01 00000000:00000000 00:00000000 00000000 0 0 %d\n", i, 10000+(i%50000), 1000+i)
	}
	tcpBuf.WriteString("5000: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 9001\n5001: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 9002\n5002: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 9003\n5003: 00000000:D431 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 9004\n")
	udpRaw := "  sl  local_address rem_address   st tx_queue rx_queue\n   0: 00000000:0035 00000000:0000 07 00000000:00000000\n   1: 00000000:D431 00000000:0000 07 00000000:00000000\n"
	scratch, seen := make([]byte, 64*1024), map[int]bool{}
	ports := parseProcNetListeningPortsReader(strings.NewReader(tcpBuf.String()), true, scratch, seen, nil)
	ports = parseProcNetListeningPortsReader(strings.NewReader(udpRaw), false, scratch, seen, ports)
	tAssert(t, len(ports) == 4 && seen[22] && seen[443] && seen[54321] && seen[53], "ports=%v", ports)
}

func TestJustForwardTrafficSnapshotSingleRPCAndCompositeEpoch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell mock dataplane requires unix")
	}
	dir := t.TempDir()
	countFile, mockDP := filepath.Join(dir, "snapshot_rpc_count"), filepath.Join(dir, "mock-dp.sh")
	tMust(t, os.WriteFile(mockDP, []byte(fmt.Sprintf(`#!/bin/sh
while IFS= read -r line; do
  id=$(printf '%%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p'); [ -z "$id" ] && id=1
  case "$line" in
    *'"op":"snapshot"'*) printf 'x\n' >> %q; printf '{"type":"stats","id":%%s,"ok":true,"guards":[{"ruleId":77,"port":18081,"protocol":"tcp","tcpReady":true,"in":300,"out":600,"conns":3,"epoch":"dp-ep-guard"},{"ruleId":88,"port":24443,"protocol":"tcp","tcpReady":true,"in":1200,"out":2400,"conns":5,"epoch":"dp-ep-jf-1"}]}\n' "$id" ;;
    *) printf '{"type":"ack","id":%%s,"ok":true}\n' "$id" ;;
  esac
done
`, countFile)), 0755))
	prevDP := rustDataplane
	dp := &rustDataplaneClient{binaryPath: mockDP, pending: map[uint64]chan rustDataplaneMessage{}, activeRules: map[string]guardRule{}}
	dp.enabled.Store(true)
	rustDataplane = dp
	t.Cleanup(func() { dp.stop(); rustDataplane = prevDP })
	_, _, err := dp.call("ping", nil, true)
	tMust(t, err)

	states := []localRuleState{{RuleID: 77, Port: "18081", Protocol: "tcp", ForwardType: "guard"}, {RuleID: 88, Port: "24443", Protocol: "both", ForwardType: "justforward"}}
	gOnly := guardNativeTrafficSnapshot(states)
	_, leaked := gOnly["24443"]
	tAssert(t, !leaked && gOnly["18081"].counters.In == 300, "guardNativeTrafficSnapshot: %+v", gOnly)

	_ = os.Remove(countFile)
	all := collectNativeTrafficSamples(states)
	rawCnt, err := os.ReadFile(countFile)
	tMust(t, err)
	tAssert(t, strings.Count(string(rawCnt), "x") == 1 && all["18081"].source == trafficSourceGuardNative && all["18081"].counters.In == 300 && all["24443"].source == trafficSourceJustForwardNative && all["24443"].counters.In == 1200, "mixed native snapshot: %+v", all)

	pureBPF := mergeJustForwardTrafficSample("bpf-epoch-A", 100, 200, nativeTrafficSample{}, false)
	tAssert(t, pureBPF.epoch == "bpf-epoch-A" && pureBPF.counters.In == 100 && pureBPF.counters.Out == 200, "pure BPF merge")
	beforeR := mergeJustForwardTrafficSample("bpf-epoch-A", 100, 200, nativeTrafficSample{counters: trafficCounters{500, 700, 4}, epoch: "dp-epoch-1"}, true)
	afterR := mergeJustForwardTrafficSample("bpf-epoch-A", 100, 200, nativeTrafficSample{counters: trafficCounters{50, 60, 1}, epoch: "dp-epoch-2"}, true)
	tAssert(t, beforeR.counters.In == 600 && beforeR.counters.Out == 900 && beforeR.counters.Connections == 4 && beforeR.epoch != "bpf-epoch-A" && beforeR.epoch != afterR.epoch, "composite epoch merge")
}

func TestJustForwardSockmapGuardCoexistenceAndFirewall(t *testing.T) {
	sockmapAct := action{Op: "apply", RuleID: 501, ForwardType: "justforward", Protocol: "both", SourcePort: 24443, PortForward: &PortForwardSpec{RuleID: 501, Tool: "justforward", JustForwardTCPMode: "sockmap", Protocol: "both", ListenPort: 24443, TargetHost: "198.51.100.10", TargetPort: 34443}}
	tcAct := action{Op: "apply", RuleID: 502, ForwardType: "justforward", Protocol: "both", SourcePort: 24444, PortForward: &PortForwardSpec{RuleID: 502, Tool: "justforward", JustForwardTCPMode: "tc_l4", Protocol: "both", ListenPort: 24444, TargetHost: "198.51.100.10", TargetPort: 34444}}
	tAssert(t, isJustForwardSockmapAction(sockmapAct) && !isJustForwardSockmapAction(tcAct), "isJustForwardSockmapAction")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	tMust(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	sockmapAct.SourcePort, sockmapAct.PortForward.ListenPort = port, port
	gRule := guardRule{RuleID: 501, ListenPort: port, TargetIP: "198.51.100.10", TargetPort: 34443, BackendForwardType: "justforward", Protocol: "tcp", EngineMode: "justforward_sockmap", Policy: protocolPolicy{BlockHTTP: true}}
	srv, id := &protocolGuardServer{rule: gRule, tcpLn: ln, done: make(chan struct{})}, guardID(gRule)
	protocolGuardMu.Lock()
	protocolGuards[id] = srv
	protocolGuardMu.Unlock()
	t.Cleanup(func() { stopProtocolGuard(id) })

	stopObsoleteProtocolGuardsBeforeActions([]guardRule{gRule}, []action{sockmapAct})
	protocolGuardMu.Lock()
	stillAlive := protocolGuards[id] == srv && !isChannelClosed(srv.done)
	protocolGuardMu.Unlock()
	tAssert(t, stillAlive, "killed active justforward_sockmap guard")

	tcSwitch := tcAct
	tcSwitch.RuleID, tcSwitch.SourcePort, tcSwitch.PortForward.RuleID, tcSwitch.PortForward.ListenPort = 501, port, 501, port
	stopObsoleteProtocolGuardsBeforeActions(nil, []action{tcSwitch})
	protocolGuardMu.Lock()
	stopped := protocolGuards[id] == nil
	protocolGuardMu.Unlock()
	tAssert(t, stopped, "sockmap guard did not stop on tc_l4 switch")

	t.Setenv("JUSTFORWARD_ENABLE_XDP", "")
	tAssert(t, !justforwardXDPEnabled(), "XDP must default false")
	t.Setenv("JUSTFORWARD_ENABLE_XDP", "1")
	tAssert(t, justforwardXDPEnabled(), "XDP=1 must enable")

	probePort := pickFreePort(t, "tcp")
	tMust(t, ensureJustForwardTunnelProbeListener(probePort))
	t.Cleanup(func() { stopJustForwardTunnelProbeListener(probePort) })
	fwPorts, _ := collectManagedHostFirewallPorts()
	tAssert(t, slices.Contains(fwPorts, hostFirewallPortSpec{Proto: "tcp", Port: probePort}), "missing probe port %d in %+v", probePort, fwPorts)

	actTC := action{Op: "apply", RuleID: 888, SourcePort: 28888, ForwardType: "justforward", Protocol: "both", TargetIP: "198.51.100.5", TargetPort: 8388, PortForward: &PortForwardSpec{RuleID: 888, Tool: "justforward", JustForwardTCPMode: "tc_l4", Protocol: "both", ListenPort: 28888, TargetHost: "198.51.100.5", TargetPort: 8388}}
	actSock, pfSock := actTC, *actTC.PortForward
	pfSock.JustForwardTCPMode = "sockmap"
	actSock.PortForward = &pfSock
	tAssert(t, actionCommandSignature(actTC) != actionCommandSignature(actSock), "signature must distinguish TCP mode")

	ordered := prepareDesiredActionJobsWithOwnerResolver([]actionJob{
		{action: action{Op: "apply", StatusType: "tunnel", TunnelID: 12, SourcePort: 24000, ForwardType: "justforward-tunnel-probe", Protocol: "both"}, done: make(chan struct{})},
		{action: action{Op: "apply", RuleID: jfExitRuleIDBit | 12, TunnelID: 12, SourcePort: 24001, ForwardType: "justforward", Protocol: "both"}, done: make(chan struct{})},
		{action: action{Op: "apply", StatusType: "runtime", ForwardType: "gost-runtime-sync"}, done: make(chan struct{})},
		{action: action{Op: "apply", StatusType: "runtime", ForwardType: "realm-tunnel-sync"}, done: make(chan struct{})},
	}, func(a action) string {
		if a.ForwardType == "justforward-tunnel-probe" {
			return "gost-tunnel-exit"
		}
		return ""
	})
	var gotProbe, gotExit *actionJob
	for i := range ordered {
		switch ordered[i].action.ForwardType {
		case "justforward-tunnel-probe":
			gotProbe = &ordered[i]
		case "justforward":
			gotExit = &ordered[i]
		}
	}
	tAssert(t, gotProbe != nil && len(gotProbe.prerequisites) >= 2 && gotExit != nil && len(gotExit.prerequisites) >= 1, "runtime sync prereqs")
	tAssert(t, !reconcileJustForwardTunnelProbes(map[int]bool{probePort: true}) && reconcileJustForwardTunnelProbes(map[int]bool{}) && !isJustForwardTunnelProbeListening(probePort), "reconcile probe")
}

func TestJustForwardWeightedLoadBalanceLatencyAndZeroDropGenFencing(t *testing.T) {
	strat, w := parseJustForwardBalanceSpec("round_robin: 5, 2, 0, -3, 99999", 6)
	tAssert(t, strat == jfBPFLBRoundRobin && slices.Equal(w, []uint32{5, 2, 1, 1, jfBPFMaxBackendWeight, 1}), "weighted rr parse: strat=%d w=%v", strat, w)

	latStrat, latW := parseJustForwardBalanceSpec("latency", 3)
	tAssert(t, latStrat == jfBPFLBLatency && slices.Equal(latW, []uint32{1, 1, 1}), "latency parse: strat=%d w=%v", latStrat, latW)
	tAssert(t, parseJustForwardBalanceStrategy("least_conn") == jfBPFLBLatency && parseJustForwardBalanceStrategy("p2c") == jfBPFLBLatency, "least_conn/p2c alias")

	backends := []jfBPFBackendVal{
		{Family: jfBPFAfInet, Healthy: 1, Port: htonsU16(443), Weight: 3},
		{Family: jfBPFAfInet, Healthy: 0, Port: htonsU16(443), Weight: 5},
		{Family: jfBPFAfInet, Healthy: 1, Port: htonsU16(443), Weight: 2},
		{Family: jfBPFAfInet6, Healthy: 1, Port: htonsU16(443), Weight: 7},
	}
	tAssert(t, computeJustForwardHealthyTotalWeight(backends, jfBPFAfInet) == 5 && computeJustForwardHealthyTotalWeight(backends, jfBPFAfInet6) == 7, "healthy total weight per family")
	allDead := []jfBPFBackendVal{{Family: jfBPFAfInet, Healthy: 0, Port: htonsU16(443), Weight: 3}}
	tAssert(t, computeJustForwardHealthyTotalWeight(allDead, jfBPFAfInet) == 0, "all-unhealthy total weight must be 0")

	base := PortForwardSpec{RuleID: 1, ListenPort: 24443, BindIP: "", InterfaceName: "eth0", Balance: "round_robin", RateLimitMbps: 0}
	tAssert(t, shouldBumpJustForwardRuleGen(0, base, base, nil, []string{"10.0.0.1:443"}, false), "initial gen=0 must bump")
	// Scale-out (appending new exits), rate-limit updates, and LB strategy changes must NOT bump generation (zero-drop).
	scaled := base
	scaled.Balance, scaled.RateLimitMbps = "latency", 100
	tAssert(t, !shouldBumpJustForwardRuleGen(2, base, scaled, []string{"10.0.0.1:443", "10.0.0.2:443"}, []string{"10.0.0.1:443", "10.0.0.2:443", "10.0.0.3:443"}, false), "scale-out / strategy / rate change must not drop live flows")
	// Removing or replacing any existing backend (e.g. DDNS IP change) MUST bump generation (CEX-5 fencing).
	tAssert(t, shouldBumpJustForwardRuleGen(2, base, base, []string{"10.0.0.1:443", "10.0.0.2:443"}, []string{"10.0.0.1:443"}, false), "backend removal must bump")
	tAssert(t, shouldBumpJustForwardRuleGen(2, base, base, []string{"10.0.0.1:443"}, []string{"10.0.0.9:443"}, false), "DDNS/target IP replacement must bump")
	movedPort := base
	movedPort.ListenPort = 24444
	tAssert(t, shouldBumpJustForwardRuleGen(2, base, movedPort, []string{"10.0.0.1:443"}, []string{"10.0.0.1:443"}, false), "listenPort change must bump")

	// EWMA RTT & inverse-latency weight offloading + 15% hysteresis deadband.
	ewma := updateJustForwardEwmaRttUs(0, 20_000)
	tAssert(t, ewma == 20_000, "initial ewma=%d", ewma)
	ewma = updateJustForwardEwmaRttUs(ewma, 60_000)
	tAssert(t, ewma == 30_000, "smoothed ewma=%d", ewma)

	latBackends := []jfBPFBackendVal{
		{Family: jfBPFAfInet, Healthy: 1, Port: htonsU16(443), Weight: 1},
		{Family: jfBPFAfInet, Healthy: 1, Port: htonsU16(443), Weight: 1},
		{Family: jfBPFAfInet, Healthy: 1, Port: htonsU16(443), Weight: 1},
		{Family: jfBPFAfInet, Healthy: 0, Port: htonsU16(443), Weight: 1},
	}
	rtts := []uint64{20_000, 80_000, 2_000_000, 10_000} // 20ms, 80ms, 2000ms (clamped to floor 5), dead(ignored)
	lw, changed := computeJustForwardLatencyWeights(latBackends, rtts)
	tAssert(t, changed && lw[0] == 100 && lw[1] == 25 && lw[2] == 5 && lw[3] == 1, "inverse latency weights: changed=%v lw=%v", changed, lw)
	for i := range latBackends {
		latBackends[i].Weight = lw[i]
	}
	// Minor jitter (<15% weight shift) must NOT trigger map churn.
	_, jitterChanged := computeJustForwardLatencyWeights(latBackends, []uint64{20_000, 75_000, 2_000_000, 10_000})
	tAssert(t, !jitterChanged, "minor jitter should stay within 15%% deadband")
	// Significant degradation (>=15% shift) MUST rebalance weights.
	lw2, shiftChanged := computeJustForwardLatencyWeights(latBackends, []uint64{100_000, 25_000, 2_000_000, 10_000})
	tAssert(t, shiftChanged && lw2[1] == 100 && lw2[0] == 25, "degradation rebalance: changed=%v lw2=%v", shiftChanged, lw2)

	// Per-family cumulative weight encoding/decoding bijection & IP address roundtrip.
	enc, totals := encodeJustForwardBPFBackends(backends)
	tAssert(t, totals[jfBPFAfInet] == 5 && totals[jfBPFAfInet6] == 7 && enc[0].Weight == 3 && enc[1].Weight == 0 && enc[2].Weight == 5 && enc[3].Weight == 7, "cumulative encode: totals=%v enc=%+v", totals, enc)
	dec := decodeJustForwardBPFBackends(enc, true)
	tAssert(t, dec[0].Weight == 3 && dec[1].Weight == 1 && dec[2].Weight == 2 && dec[3].Weight == 7, "cumulative decode: %+v", dec)
	decLegacy := decodeJustForwardBPFBackends([]jfBPFBackendVal{{Family: jfBPFAfInet, Healthy: 1, Port: htonsU16(443), Weight: 1}, {Family: jfBPFAfInet, Healthy: 1, Port: htonsU16(443), Weight: 1}}, false)
	tAssert(t, decLegacy[0].Weight == 1 && decLegacy[1].Weight == 1, "legacy decode: %+v", decLegacy)

	v4ip, fam4, ok4 := addrToJFIP(netip.MustParseAddr("198.51.100.42"))
	v4back, ok4b := jfIPToAddr(v4ip, fam4)
	v6ip, fam6, ok6 := addrToJFIP(netip.MustParseAddr("2001:db8:abcd::42"))
	v6back, ok6b := jfIPToAddr(v6ip, fam6)
	_, okZero := jfIPToAddr(jfBPFIPAddr{}, jfBPFAfInet)
	tAssert(t, ok4 && ok4b && v4back == netip.MustParseAddr("198.51.100.42") && ok6 && ok6b && v6back == netip.MustParseAddr("2001:db8:abcd::42") && !okZero, "jfIPToAddr roundtrip")

	// Go fallback failover proxy strategy normalization (case-insensitive & weighted syntax).
	tAssert(t, normalizeFailoverSpec(failoverSpec{Strategy: "LATENCY"}).Strategy == "round_robin", "LATENCY normalize")
	tAssert(t, normalizeFailoverSpec(failoverSpec{Strategy: "round_robin: 3, 1"}).Strategy == "round_robin", "weighted rr normalize")
	tAssert(t, normalizeFailoverSpec(failoverSpec{Strategy: "iphash: 2, 1"}).Strategy == "ip_hash", "weighted iphash normalize")

	// Rehydration mode & balance strategy reconstruction from pinned jf_rules_map keys/flags.
	p1, m1 := reconstructJustForwardRehydratedMode(true, false, true, false)
	p2, m2 := reconstructJustForwardRehydratedMode(false, true, false, false)
	p3, m3 := reconstructJustForwardRehydratedMode(true, true, true, false)
	p4, m4 := reconstructJustForwardRehydratedMode(false, true, false, true)
	tAssert(t, p1 == "tcp" && m1 == "tc_l4", "tcp tc_l4 reconstruct: %s %s", p1, m1)
	tAssert(t, p2 == "udp" && m2 == "sockmap", "udp reconstruct: %s %s", p2, m2)
	tAssert(t, p3 == "both" && m3 == "tc_l4", "both tc_l4 reconstruct: %s %s", p3, m3)
	tAssert(t, p4 == "both" && m4 == "sockmap", "both sockmap reconstruct: %s %s", p4, m4)
	tAssert(t, justForwardBalanceStrategyName(jfBPFLBFallback) == "fallback" &&
		justForwardBalanceStrategyName(jfBPFLBRoundRobin) == "round_robin" &&
		justForwardBalanceStrategyName(jfBPFLBRandom) == "random" &&
		justForwardBalanceStrategyName(jfBPFLBIPHash) == "ip_hash" &&
		justForwardBalanceStrategyName(jfBPFLBLatency) == "latency", "balance strategy names")
}
