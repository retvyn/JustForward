package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	tAssert(t, parseJustForwardBalanceStrategy("least_conn") == jfBPFLBLatency && parseJustForwardBalanceStrategy("leastconn") == jfBPFLBLatency && parseJustForwardBalanceStrategy("p2c") == jfBPFLBLatency, "least_conn/leastconn/p2c alias")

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

func TestAuditRegressionsAgent(t *testing.T) {
	// P1-04: matchJustForwardRuleRemoval enforces (ruleID, port) matching semantics.
	tAssert(t, matchJustForwardRuleRemoval(101, 10001, "both", 101, 10001, "both"), "exact (id, port) match")
	tAssert(t, !matchJustForwardRuleRemoval(101, 10002, "both", 101, 10001, "both"), "migrated ruleID on new port must NOT be removed by old port cleanup")
	tAssert(t, !matchJustForwardRuleRemoval(102, 10001, "both", 101, 10001, "both"), "different ruleID on old port must NOT be removed by stale ruleID cleanup")
	tAssert(t, matchJustForwardRuleRemoval(102, 10001, "both", 0, 10001, "both"), "port-only cleanup (ruleID=0) matches port")
	tAssert(t, matchJustForwardRuleRemoval(101, 10002, "both", 101, 0, "both"), "rule-ID-only cleanup (port=0) matches ruleID")
	tAssert(t, !matchJustForwardRuleRemoval(101, 10001, "tcp", 101, 10001, "udp"), "non-overlapping protocol does not match")

	// P1-05: Realm tunnel exit TOML parser + live Unix API endpoint verification (partial bind fails, full bind passes).
	tomlCfg := "[log]\nlevel = \"warn\"\n\n[network]\nno_tcp = false\nuse_udp = false\n\n[[endpoints]]\nid = \"jf-exit-24001\"\nlisten = \"[::0]:24001\"\nremote = \"127.0.0.1:9\"\nnetwork = { use_udp = false }\n\n[[endpoints]]\nid = \"jf-exit-24002\"\nlisten = \"[::0]:24002\"\nremote = \"198.51.100.10:51820\"\nnetwork = { no_tcp = true, use_udp = true }\n\n[[endpoints]]\nid = \"jf-exit-24003\"\nlisten = \"[::0]:24003\"\nremote = \"198.51.100.10:8443\"\nnetwork = { use_udp = true }\n"
	desired := parseRealmTunnelExitDesiredEndpoints(tomlCfg)
	tAssert(t, len(desired) == 3, "parsed desired endpoints: %+v", desired)
	tAssert(t, desired[0] == (realmDesiredEndpoint{ID: "jf-exit-24001", Remote: "127.0.0.1:9", Port: 24001, WantTCP: true, WantUDP: false}), "ep0: %+v", desired[0])
	tAssert(t, desired[1] == (realmDesiredEndpoint{ID: "jf-exit-24002", Remote: "198.51.100.10:51820", Port: 24002, WantTCP: false, WantUDP: true}), "ep1: %+v", desired[1])
	tAssert(t, desired[2] == (realmDesiredEndpoint{ID: "jf-exit-24003", Remote: "198.51.100.10:8443", Port: 24003, WantTCP: true, WantUDP: true}), "ep2: %+v", desired[2])
	partial := []realmEndpointSnapshot{{ID: "jf-exit-24001", Remote: "127.0.0.1:9", Listen: "[::]:24001", TCPListening: true, UDPListening: false}}
	tAssert(t, len(missingRealmTunnelExitEndpoints(desired, partial)) == 2, "partial bind must detect 2 missing endpoints")
	wrongProto := []realmEndpointSnapshot{
		{ID: "jf-exit-24001", Remote: "127.0.0.1:9", Listen: "[::]:24001", TCPListening: true, UDPListening: false},
		{ID: "jf-exit-24002", Remote: "198.51.100.10:51820", Listen: "[::]:24002", TCPListening: true, UDPListening: false},
		{ID: "jf-exit-24003", Remote: "198.51.100.10:8443", Listen: "[::]:24003", TCPListening: true, UDPListening: true},
	}
	tAssert(t, len(missingRealmTunnelExitEndpoints(desired, wrongProto)) == 1, "wrong protocol listener must be caught")
	extraTCPOnUDP := []realmEndpointSnapshot{
		{ID: "jf-exit-24001", Remote: "127.0.0.1:9", Listen: "[::]:24001", TCPListening: true, UDPListening: false},
		{ID: "jf-exit-24002", Remote: "198.51.100.10:51820", Listen: "[::]:24002", TCPListening: true, UDPListening: true},
		{ID: "jf-exit-24003", Remote: "198.51.100.10:8443", Listen: "[::]:24003", TCPListening: true, UDPListening: true},
	}
	tAssert(t, len(missingRealmTunnelExitEndpoints(desired, extraTCPOnUDP)) == 1, "unwanted extra TCP listener on pure-UDP endpoint must be caught")
	full := []realmEndpointSnapshot{
		{ID: "jf-exit-24001", Remote: "127.0.0.1:9", Listen: "[::]:24001", TCPListening: true, UDPListening: false},
		{ID: "jf-exit-24002", Remote: "198.51.100.10:51820", Listen: "[::]:24002", TCPListening: false, UDPListening: true},
		{ID: "jf-exit-24003", Remote: "198.51.100.10:8443", Listen: "[::]:24003", TCPListening: true, UDPListening: true},
	}
	tAssert(t, len(missingRealmTunnelExitEndpoints(desired, full)) == 0, "all bound must pass")

	// Live Unix HTTP mock verifying verifyRealmTunnelExitEndpoints fails on partial startup even when /health is 200.
	sockDir, err := os.MkdirTemp("/tmp", "jf-re-*")
	tMust(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "re.sock")
	ln, err := net.Listen("unix", sockPath)
	tMust(t, err)
	defer ln.Close()
	liveSet := partial
	healthDegraded := false
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/endpoints" {
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "endpoints": liveSet})
			return
		}
		if healthDegraded {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 1, "status": "degraded", "errors": []string{"port busy"}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "status": "ok", "endpoints": len(liveSet)})
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	tAssert(t, unixDo(sockPath, false, 2*time.Second, func(c context.Context, a unixAPIClient) error {
		return verifyRealmTunnelExitEndpoints(c, a, desired)
	}) != nil, "partial bind must fail verifyRealmTunnelExitEndpoints")
	// Adopted daemon control API must remain detectable while /endpoints lags behind disk config
	// or /health is temporarily 503 during a reload conflict so hot-reload/rollback never kills it.
	healthDegraded = true
	tAssert(t, realmTunnelExitControlAPILive(sockPath), "degraded adopted daemon with live /endpoints must stay reloadable")
	healthDegraded = false
	liveSet = full
	tMust(t, unixDo(sockPath, false, 2*time.Second, func(c context.Context, a unixAPIClient) error {
		return verifyRealmTunnelExitEndpoints(c, a, desired)
	}))

	// P2-02: Realm API payload & action signature propagate autoFailback=false.
	fVal := false
	pSticky := buildRealmAPIEndpointPayload("jf-port-18000-tcp", PortForwardSpec{Tool: "realm", Protocol: "tcp", ListenPort: 18000, TargetHost: "1.1.1.1", TargetPort: 443, ExtraRemotes: []string{"1.0.0.1:443"}, Balance: "ha: 1, 1", AutoFailback: &fVal})
	netMap, _ := pSticky["network"].(map[string]any)
	tAssert(t, netMap["auto_failback"] == false, "expected auto_failback=false in Realm API payload: %+v", netMap)
	a1 := action{Op: "apply", RuleID: 55, ForwardType: "realm", Protocol: "tcp", SourcePort: 18000, PortForward: &PortForwardSpec{RuleID: 55, Tool: "realm", Protocol: "tcp", ListenPort: 18000, TargetHost: "1.1.1.1", TargetPort: 443, ExtraRemotes: []string{"1.0.0.1:443"}, Balance: "ha: 1, 1"}}
	a2 := a1
	pf2 := *a1.PortForward
	pf2.AutoFailback = &fVal
	a2.PortForward = &pf2
	tAssert(t, actionCommandSignature(a1) != actionCommandSignature(a2), "toggling autoFailback must change actionCommandSignature")

	// P2-03 + Risk A: userspace UDP mode cleanly separates eBPF vs Rust dataplane ownership.
	tAssert(t, isPureJustForwardUserspaceSpec(PortForwardSpec{Tool: "justforward", Protocol: "udp", JustForwardTCPMode: "tc_l4", JustForwardUDPMode: "userspace"}), "pure udp userspace needs no jf_rules_map")
	tAssert(t, isPureJustForwardUserspaceSpec(PortForwardSpec{Tool: "justforward", Protocol: "both", JustForwardTCPMode: "sockmap", JustForwardUDPMode: "userspace"}), "sockmap+userspace udp needs no jf_rules_map")
	tAssert(t, !isPureJustForwardUserspaceSpec(PortForwardSpec{Tool: "justforward", Protocol: "both", JustForwardTCPMode: "tc_l4", JustForwardUDPMode: "userspace"}), "tc_l4 tcp + userspace udp still needs tcp jf_rules_map")
	udpDPAct := action{Op: "apply", RuleID: 503, ForwardType: "justforward", Protocol: "both", SourcePort: 24445, PortForward: &PortForwardSpec{RuleID: 503, Tool: "justforward", JustForwardTCPMode: "tc_l4", JustForwardUDPMode: "userspace", Protocol: "both", ListenPort: 24445, TargetHost: "198.51.100.10", TargetPort: 34445}}
	tAssert(t, isJustForwardDataplaneAction(udpDPAct) && actionDependsOnProtocolGuard(udpDPAct), "userspace UDP action must be treated as dataplane action")
	pureUDPKernelAct := action{Op: "apply", RuleID: 504, ForwardType: "justforward", Protocol: "udp", SourcePort: 24446, PortForward: &PortForwardSpec{RuleID: 504, Tool: "justforward", JustForwardTCPMode: "sockmap", JustForwardUDPMode: "tc_l4", Protocol: "udp", ListenPort: 24446, TargetHost: "198.51.100.10", TargetPort: 34446}}
	tAssert(t, !isJustForwardSockmapAction(pureUDPKernelAct) && !isJustForwardDataplaneAction(pureUDPKernelAct) && !actionDependsOnProtocolGuard(pureUDPKernelAct), "pure UDP tc_l4 must NOT be treated as sockmap/dataplane even when JustForwardTCPMode=sockmap")

	// P1-04 protocol-aware port ownership: deleting TCP rule 101@20000 while UDP rule 102@20000 is active must clean TCP;
	// deleting TCP rule 101@20000 while TCP rule 103@20000 took over must preserve port-keyed TCP resources.
	desiredRunningRuleMu.Lock()
	origByPort, origByRulePort := desiredRunningRulesByPort, desiredRunningRulesByRulePort
	desiredRunningRulesByPort = map[string]runningRule{
		actionPortProtocolKey(20000, "udp"): {RuleID: 102, SourcePort: 20000, Protocol: "udp"},
		actionPortProtocolKey(20001, "tcp"): {RuleID: 103, SourcePort: 20001, Protocol: "tcp"},
	}
	desiredRunningRulesByRulePort = map[string]runningRule{
		runningRuleIDPortKey(102, 20000): {RuleID: 102, SourcePort: 20000, Protocol: "udp"},
		runningRuleIDPortKey(103, 20001): {RuleID: 103, SourcePort: 20001, Protocol: "tcp"},
	}
	desiredRunningRuleMu.Unlock()
	defer func() {
		desiredRunningRuleMu.Lock()
		desiredRunningRulesByPort, desiredRunningRulesByRulePort = origByPort, origByRulePort
		desiredRunningRuleMu.Unlock()
	}()
	freeTCP, ownedTCP := splitUnownedRemoveProtocols(101, 20000, "tcp")
	tAssert(t, freeTCP == "tcp" && ownedTCP == "", "TCP remove alongside UDP sibling must clean TCP: free=%q owned=%q", freeTCP, ownedTCP)
	freeBoth, ownedBoth := splitUnownedRemoveProtocols(101, 20000, "both")
	tAssert(t, freeBoth == "tcp" && ownedBoth == "udp", "both remove alongside UDP sibling must clean TCP and protect UDP: free=%q owned=%q", freeBoth, ownedBoth)
	freeTake, ownedTake := splitUnownedRemoveProtocols(101, 20001, "tcp")
	tAssert(t, freeTake == "" && ownedTake == "tcp", "TCP remove after TCP takeover must preserve port-keyed TCP resources: free=%q owned=%q", freeTake, ownedTake)

	// P1-03: Removing a JustForward probe listener in syncDesiredState must NOT short-circuit exit rule reconciliation.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	tMust(t, err)
	probePort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()
	tMust(t, ensureJustForwardTunnelProbeListener(probePort))
	t.Cleanup(func() { reconcileJustForwardTunnelProbes(nil) })
	tAssert(t, isJustForwardTunnelProbeListening(probePort), "expected active probe listener on %d", probePort)
	tmpState := t.TempDir()
	origStateDir, origRecPath := agentStateDir, desiredStateRecordPath
	agentStateDir, desiredStateRecordPath = tmpState, filepath.Join(tmpState, "desired_records.json")
	actionRt.recordMu.Lock()
	origRecs, origLoaded := actionRt.records, actionRt.recordsLoaded
	actionRt.records, actionRt.recordsLoaded = map[string]desiredActionRecord{}, true
	actionRt.recordMu.Unlock()
	desiredRevisionMu.Lock()
	origRev := desiredLastReceivedRevision
	desiredLastReceivedRevision = 0
	desiredRevisionMu.Unlock()
	defer func() {
		agentStateDir, desiredStateRecordPath = origStateDir, origRecPath
		actionRt.recordMu.Lock()
		actionRt.records, actionRt.recordsLoaded = origRecs, origLoaded
		actionRt.recordMu.Unlock()
		desiredRevisionMu.Lock()
		desiredLastReceivedRevision = origRev
		desiredRevisionMu.Unlock()
	}()
	_ = syncDesiredState(Config{}, &desiredState{Version: 1, ConfigRevision: 1, ConfigHash: "p1-03-empty", IssuedAt: time.Now().Unix(), Actions: nil})
	tAssert(t, !isJustForwardTunnelProbeListening(probePort), "probe listener must be removed during syncDesiredState")

	// R3: processExeMatchesBinaryOnDisk rejects deleted binaries from prior Realm version.
	tAssert(t, !processExeMatchesBinaryOnDisk("/usr/local/bin/realm (deleted)", "/usr/local/bin/realm"), "deleted running binary must not be adopted")

	// R5: collectSharedRuntimeReadyTunnelPorts returns empty slice when runtime configs are absent/empty.
	tAssert(t, len(collectSharedRuntimeReadyTunnelPortsForAction(action{ForwardType: "gost-runtime-sync"})) == 0, "empty GOST config must not report ready ports")

	// Risk B / R7: Go protocol guard fallback candidates, strategy validation, latency-adaptive routing & live UDP failover (closed port + silent blackhole).
	poolAddrs := func(p *guardTargetPool, clientAddr net.Addr) []string {
		indices := p.orderedTargetIndices(guardClientIPFromAddr(clientAddr), nil)
		out := make([]string, 0, len(indices))
		for _, idx := range indices {
			out = append(out, p.targets[idx].addr)
		}
		return out
	}
	srvG := newProtocolGuardServer(guardRule{
		RuleID: 99, ListenPort: 29999, TargetIP: "127.0.0.1", TargetPort: 1, Balance: "fallback",
		BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: 2}, {TargetIP: "127.0.0.1", TargetPort: 3}},
	})
	defer srvG.close()
	tAssert(t, slices.Equal(poolAddrs(srvG.tcpTargets, nil), []string{"127.0.0.1:1", "127.0.0.1:2", "127.0.0.1:3"}), "fallback tcp candidates: %v", poolAddrs(srvG.tcpTargets, nil))
	tAssert(t, slices.Equal(poolAddrs(srvG.udpTargets, nil), []string{"127.0.0.1:1", "127.0.0.1:2", "127.0.0.1:3"}), "fallback udp candidates: %v", poolAddrs(srvG.udpTargets, nil))
	srvRR := newProtocolGuardServer(guardRule{
		RuleID: 100, ListenPort: 29998, TargetIP: "127.0.0.1", TargetPort: 1, Balance: "round_robin",
		BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: 2}},
	})
	defer srvRR.close()
	firstRR, secondRR := poolAddrs(srvRR.tcpTargets, nil), poolAddrs(srvRR.tcpTargets, nil)
	tAssert(t, firstRR[0] == "127.0.0.1:1" && secondRR[0] == "127.0.0.1:2", "round_robin candidates rotate: %v / %v", firstRR, secondRR)
	srvV6 := newProtocolGuardServer(guardRule{RuleID: 101, ListenPort: 29997, TargetIP: "[::1]", TargetPort: 443, BackupTargets: []guardBackupTarget{{TargetIP: "[2001:db8::1]", TargetPort: 8443}}})
	defer srvV6.close()
	tAssert(t, slices.Equal(poolAddrs(srvV6.tcpTargets, nil), []string{"[::1]:443", "[2001:db8::1]:8443"}), "bracketed IPv6 candidates: %v", poolAddrs(srvV6.tcpTargets, nil))
	tAssert(t, validateGuardRuleBalance(guardRule{RuleID: 102, Balance: "bogus_algo", BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: 2}}}) != nil, "unknown balance strategy must be rejected")
	for _, alias := range []string{"fallback", "fifo", "ha", "failover", "round_robin", "roundrobin", "round", "rr", "random", "rand", "ip_hash", "iphash", "hash", "latency", "least_latency", "rtt", "ewma", "least_conn", "leastconn", "lc", "p2c", "LEASTCONN: 2, 1", ""} {
		tAssert(t, validateGuardRuleBalance(guardRule{RuleID: 103, Balance: alias, BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: 2}}}) == nil, "supported balance alias %q must be accepted", alias)
	}
	tAssert(t, validateGuardRuleBalance(guardRule{RuleID: 104, Balance: "bogus_algo"}) == nil, "single-target rule without backups ignores balance strategy")
}

func TestRecheckGoGuardFallbackMarkTrafficLatencyAndUDPFailover(t *testing.T) {
	// Save and disable Rust dataplane to exercise real Go Guard fallback paths end-to-end.
	prevEnabled := rustDataplane.enabled.Swap(false)
	t.Cleanup(func() { rustDataplane.enabled.Store(prevEnabled) })

	// 1. R2: Real heartbeat guardRule (MarkValue: 0, EngineMode: "justforward_sockmap") entering syncProtocolGuards -> Go branch
	// must enrich MarkValue AND be accounted by justforwardNativeTrafficSnapshotWithDP (pure UDP, sockmap TCP, hybrid TCP+UDP).
	udpEchoConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	tMust(t, err)
	defer udpEchoConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := udpEchoConn.ReadFrom(buf)
			if rerr != nil {
				return
			}
			_, _ = udpEchoConn.WriteTo(append([]byte("echo:"), buf[:n]...), addr)
		}
	}()
	tcpEchoLn, err := net.Listen("tcp", "127.0.0.1:0")
	tMust(t, err)
	defer tcpEchoLn.Close()
	go func() {
		for {
			c, aerr := tcpEchoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 2048)
				n, _ := conn.Read(buf)
				if n > 0 {
					_, _ = conn.Write(append([]byte("tcp:"), buf[:n]...))
				}
			}(c)
		}
	}()

	udpEchoPort := udpEchoConn.LocalAddr().(*net.UDPAddr).Port
	tcpEchoPort := tcpEchoLn.Addr().(*net.TCPAddr).Port

	// Pure userspace UDP + Sockmap TCP + Hybrid ("both" state with "udp" guard) accounting via Go Guard.
	// Note: On unprivileged Linux containers where SO_MARK fails with EPERM, startProtocolGuard rejects unmarked sockets (R8),
	// so we test enrichment + traffic accounting via real syncProtocolGuards when permitted, and always verify Go Guard accounting directly.
	guardPortUDP := pickFreePort(t, "udp")
	guardPortTCP := pickFreePort(t, "tcp")
	rawUDPRule := guardRule{
		RuleID: 9101, ListenPort: guardPortUDP, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: udpEchoPort,
		BackendForwardType: "justforward", Protocol: "udp", EngineMode: "justforward_sockmap",
	}
	rawTCPRule := guardRule{
		RuleID: 9102, ListenPort: guardPortTCP, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: tcpEchoPort,
		BackendForwardType: "justforward", Protocol: "tcp", EngineMode: "justforward_sockmap",
	}
	syncProtocolGuards(Config{}, []guardRule{rawUDPRule, rawTCPRule})
	t.Cleanup(func() {
		stopProtocolGuard(guardID(rawUDPRule))
		stopProtocolGuard(guardID(rawTCPRule))
	})
	protocolGuardMu.Lock()
	gUDP := protocolGuards[guardID(rawUDPRule)]
	gTCP := protocolGuards[guardID(rawTCPRule)]
	protocolGuardMu.Unlock()
	if gUDP != nil && gTCP != nil {
		// Verify real heartbeat rule (MarkValue == 0) was enriched with justforwardRuleMark in Go branch!
		tAssert(t, gUDP.rule.MarkValue == justforwardRuleMark(9101), "Go branch must enrich MarkValue for pure UDP rule: got %#x", gUDP.rule.MarkValue)
		tAssert(t, gTCP.rule.MarkValue == justforwardRuleMark(9102), "Go branch must enrich MarkValue for Sockmap TCP rule: got %#x", gTCP.rule.MarkValue)

		// Send live UDP & TCP traffic through Go Guard and verify justforwardNativeTrafficSnapshotWithDP captures bytes & connections!
		uc, derr := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", guardPortUDP))
		tMust(t, derr)
		_, derr = uc.Write([]byte("hello-udp"))
		tMust(t, derr)
		_ = uc.SetReadDeadline(time.Now().Add(2 * time.Second))
		rb := make([]byte, 128)
		rn, rerr := uc.Read(rb)
		_ = uc.Close()
		tMust(t, rerr)
		tAssert(t, string(rb[:rn]) == "echo:hello-udp", "unexpected UDP reply: %q", string(rb[:rn]))

		tc, derr := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", guardPortTCP))
		tMust(t, derr)
		_, derr = tc.Write([]byte("hello-tcp"))
		tMust(t, derr)
		_ = tc.SetReadDeadline(time.Now().Add(2 * time.Second))
		rn, rerr = tc.Read(rb)
		_ = tc.Close()
		tMust(t, rerr)
		tAssert(t, string(rb[:rn]) == "tcp:hello-tcp", "unexpected TCP reply: %q", string(rb[:rn]))

		// Pure userspace UDP, Sockmap TCP, AND Hybrid (runningRule protocol="both", guard protocol="udp") must all collect Go Guard traffic!
		states := []localRuleState{
			{RuleID: 9101, Port: itoa(guardPortUDP), Protocol: "both", ForwardType: "justforward"},
			{RuleID: 9102, Port: itoa(guardPortTCP), Protocol: "tcp", ForwardType: "justforward"},
		}
		// Wait for both relay directions to publish the bytes already read by the client.
		tAssert(t, waitUntil(2*time.Second, time.Millisecond, nil, func() bool {
			return gTCP.trafficIn.Load() >= uint64(len("hello-tcp")) && gTCP.trafficOut.Load() >= uint64(len("tcp:hello-tcp"))
		}), "TCP relay counters did not settle")
		snaps := collectNativeTrafficSamples(states)
		sUDP, okUDP := snaps[itoa(guardPortUDP)]
		sTCP, okTCP := snaps[itoa(guardPortTCP)]
		tAssert(t, okUDP && sUDP.counters.In >= uint64(len("hello-udp")) && sUDP.counters.Out >= uint64(len("echo:hello-udp")) && sUDP.counters.Connections >= 1, "Go Guard UDP traffic missing from JustForward snapshot: %+v", sUDP)
		tAssert(t, okTCP && sTCP.counters.In >= uint64(len("hello-tcp")) && sTCP.counters.Out >= uint64(len("tcp:hello-tcp")) && sTCP.counters.Connections >= 1, "Go Guard TCP traffic missing from JustForward snapshot: %+v", sTCP)
	} else {
		// Unprivileged Linux without CAP_NET_ADMIN: startProtocolGuard MUST fail-closed on SO_MARK EPERM instead of binding unmarked (R8)!
		tAssert(t, gUDP == nil && gTCP == nil, "without CAP_NET_ADMIN, SO_MARK failure must prevent unmarked start")
		// Still verify Go Guard traffic accounting merge helper directly using unmarked guard server.
		srvDirect := newProtocolGuardServer(guardRule{RuleID: 9103, ListenPort: guardPortUDP, Protocol: "udp", BackendForwardType: "justforward"})
		srvDirect.trafficIn.Store(1234)
		srvDirect.trafficOut.Store(5678)
		srvDirect.trafficConns.Store(3)
		protocolGuardMu.Lock()
		protocolGuards[guardID(srvDirect.rule)] = srvDirect
		protocolGuardMu.Unlock()
		t.Cleanup(func() { stopProtocolGuard(guardID(srvDirect.rule)) })
		merged := mergeJustForwardTrafficSample("bpf-ep", 1000, 2000, goProtocolGuardTrafficSnapshotForJustForward([]localRuleState{{RuleID: 9103, Port: itoa(guardPortUDP), Protocol: "both", ForwardType: "justforward"}})[itoa(guardPortUDP)], true)
		tAssert(t, merged.counters.In == 2234 && merged.counters.Out == 7678 && merged.counters.Connections == 3 && strings.Contains(merged.epoch, "bpf-ep:"), "hybrid eBPF+Go Guard merge mismatch: %+v", merged)
	}

	// 2. F2 (UDP Fallback - Closed Primary Port -> ECONNREFUSED):
	// First packet fails via ICMP Port Unreachable without replaying old datagram; subsequent request switches to Backup!
	closedUDPConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	tMust(t, err)
	closedUDPPort := closedUDPConn.LocalAddr().(*net.UDPAddr).Port
	_ = closedUDPConn.Close()

	backupUDPConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	tMust(t, err)
	defer backupUDPConn.Close()
	backupUDPPort := backupUDPConn.LocalAddr().(*net.UDPAddr).Port
	var backupSeenMu sync.Mutex
	var backupSeen []string
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := backupUDPConn.ReadFrom(buf)
			if rerr != nil {
				return
			}
			msg := string(buf[:n])
			backupSeenMu.Lock()
			backupSeen = append(backupSeen, msg)
			backupSeenMu.Unlock()
			_, _ = backupUDPConn.WriteTo(append([]byte("backup:"), buf[:n]...), addr)
		}
	}()

	fbPort := pickFreePort(t, "udp")
	fbRule := guardRule{
		RuleID: 9110, ListenPort: fbPort, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: closedUDPPort, Protocol: "udp", Balance: "fallback",
		BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: backupUDPPort}},
	}
	startProtocolGuard(Config{}, fbRule)
	t.Cleanup(func() { stopProtocolGuard(guardID(fbRule)) })
	protocolGuardMu.Lock()
	fbSrv := protocolGuards[guardID(fbRule)]
	protocolGuardMu.Unlock()
	tAssert(t, fbSrv != nil && fbSrv.udpConn != nil, "UDP fallback Go Guard failed to start")

	c1, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", fbPort))
	tMust(t, err)
	defer c1.Close()
	_, err = c1.Write([]byte("req-1"))
	tMust(t, err)
	rb := make([]byte, 128)
	// Wait for ECONNREFUSED on primary to mark target 0 failed (req-1 must NOT be replayed to backup).
	for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); time.Sleep(15 * time.Millisecond) {
		if fbSrv.udpTargets.targets[0].consecFailures.Load() > 0 {
			break
		}
	}
	tAssert(t, fbSrv.udpTargets.targets[0].consecFailures.Load() > 0, "closed primary UDP port must record failure via ECONNREFUSED")
	backupSeenMu.Lock()
	replayedReq1 := slices.Contains(backupSeen, "req-1")
	backupSeenMu.Unlock()
	tAssert(t, !replayedReq1, "already-written req-1 must NOT be replayed to backup after ECONNREFUSED")
	// Subsequent request from the SAME client routes directly to backup!
	_, err = c1.Write([]byte("req-2"))
	tMust(t, err)
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	rn, err := c1.Read(rb)
	tMust(t, err)
	tAssert(t, string(rb[:rn]) == "backup:req-2", "subsequent request after primary failure must reach backup, got %q", string(rb[:rn]))

	// 3. F1 & F2 (Silent Blackhole Primary with explicit UDPExpectReply=true vs default UDPExpectReply=false):
	// Case 3a (F1): UDPExpectReply=true on fallback detects silent blackhole from packet 1 on continuous requests,
	// does NOT replay already-delivered packets, and routes subsequent requests from the same client to Backup.
	blackholeConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	tMust(t, err)
	defer blackholeConn.Close()
	blackholePort := blackholeConn.LocalAddr().(*net.UDPAddr).Port
	var bhRecvCount atomic.Int64
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, rerr := blackholeConn.ReadFrom(buf); rerr != nil {
				return
			}
			bhRecvCount.Add(1)
		}
	}()
	bhGuardPort := pickFreePort(t, "udp")
	bhRule := guardRule{
		RuleID: 9111, ListenPort: bhGuardPort, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: blackholePort, Protocol: "udp", Balance: "fallback",
		UDPExpectReply: true,
		BackupTargets:  []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: backupUDPPort}},
	}
	startProtocolGuard(Config{}, bhRule)
	t.Cleanup(func() { stopProtocolGuard(guardID(bhRule)) })
	protocolGuardMu.Lock()
	bhSrv := protocolGuards[guardID(bhRule)]
	protocolGuardMu.Unlock()
	tAssert(t, bhSrv != nil && bhSrv.udpConn != nil, "silent-blackhole UDP fallback Go Guard failed to start")

	c2, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", bhGuardPort))
	tMust(t, err)
	defer c2.Close()
	// Send initial req-bh-0 and continuous retries until failover occurs; req-bh-0 must NEVER be replayed to backup.
	_, err = c2.Write([]byte("req-bh-0"))
	tMust(t, err)
	gotBHReply := ""
	for i := 1; i <= 30; i++ {
		time.Sleep(120 * time.Millisecond)
		msg := fmt.Sprintf("req-bh-%d", i)
		_, err = c2.Write([]byte(msg))
		tMust(t, err)
		_ = c2.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
		if n, rerr := c2.Read(rb); rerr == nil && n > 0 {
			gotBHReply = string(rb[:n])
			break
		}
	}
	tAssert(t, strings.HasPrefix(gotBHReply, "backup:req-bh-") && gotBHReply != "backup:req-bh-0",
		"expected backup reply on subsequent retry (not replayed req-bh-0), got %q", gotBHReply)
	backupSeenMu.Lock()
	replayedBH0 := slices.Contains(backupSeen, "req-bh-0")
	backupSeenMu.Unlock()
	tAssert(t, !replayedBH0, "already-delivered req-bh-0 must NEVER be replayed to backup")

	// 4. R7 (Latency Strategy): Two backends with different latencies (slow 60ms vs fast 1ms) on UDP AND TCP must route traffic to the fast target instead of 50/50 round-robin!
	slowUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	tMust(t, err)
	defer slowUDP.Close()
	fastUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	tMust(t, err)
	defer fastUDP.Close()
	serveTaggedUDP := func(pc net.PacketConn, tag string, delay time.Duration) {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			payload := slices.Clone(buf[:n])
			go func(a net.Addr, p []byte) {
				if delay > 0 {
					time.Sleep(delay)
				}
				_, _ = pc.WriteTo(append([]byte(tag+":"), p...), a)
			}(addr, payload)
		}
	}
	go serveTaggedUDP(slowUDP, "slow", 60*time.Millisecond)
	go serveTaggedUDP(fastUDP, "fast", 0)

	latUDPPort := pickFreePort(t, "udp")
	latUDPRule := guardRule{
		RuleID: 9112, ListenPort: latUDPPort, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: slowUDP.LocalAddr().(*net.UDPAddr).Port,
		Protocol: "udp", Balance: "latency",
		BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: fastUDP.LocalAddr().(*net.UDPAddr).Port}},
	}
	startProtocolGuard(Config{}, latUDPRule)
	t.Cleanup(func() { stopProtocolGuard(guardID(latUDPRule)) })
	slowHits, fastHits := 0, 0
	for i := range 12 {
		uc, derr := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", latUDPPort))
		tMust(t, derr)
		_, derr = uc.Write([]byte(fmt.Sprintf("p%d", i)))
		tMust(t, derr)
		_ = uc.SetReadDeadline(time.Now().Add(2 * time.Second))
		rn, rerr := uc.Read(rb)
		_ = uc.Close()
		tMust(t, rerr)
		if strings.HasPrefix(string(rb[:rn]), "fast:") {
			fastHits++
		} else if strings.HasPrefix(string(rb[:rn]), "slow:") {
			slowHits++
		}
	}
	tAssert(t, fastHits >= 10 && slowHits <= 2, "UDP latency strategy must concentrate on fast target (not round-robin): fast=%d slow=%d", fastHits, slowHits)

	// TCP Latency Strategy via simulated dial RTT (slow 60ms vs fast 1ms).
	slowTCP, err := net.Listen("tcp", "127.0.0.1:0")
	tMust(t, err)
	defer slowTCP.Close()
	fastTCP, err := net.Listen("tcp", "127.0.0.1:0")
	tMust(t, err)
	defer fastTCP.Close()
	serveTaggedTCP := func(ln net.Listener, tag string) {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte(tag))
			}(c)
		}
	}
	go serveTaggedTCP(slowTCP, "slow-tcp")
	go serveTaggedTCP(fastTCP, "fast-tcp")

	fastAddr := fastTCP.Addr().String()
	latTCPPort := pickFreePort(t, "tcp")
	latTCPRule := guardRule{
		RuleID: 9113, ListenPort: latTCPPort, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: slowTCP.Addr().(*net.TCPAddr).Port,
		Protocol: "tcp", Balance: "latency",
		BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: fastTCP.Addr().(*net.TCPAddr).Port}},
	}
	startProtocolGuard(Config{}, latTCPRule)
	t.Cleanup(func() { stopProtocolGuard(guardID(latTCPRule)) })
	protocolGuardMu.Lock()
	latTCPSrv := protocolGuards[guardID(latTCPRule)]
	protocolGuardMu.Unlock()
	tAssert(t, latTCPSrv != nil && latTCPSrv.tcpLn != nil, "TCP latency Go Guard failed to start")
	// Initial real dial samples EWMA RTT directly on tcpTargets; seed realistic 60ms vs 1ms RTT to verify latency routing without test-only dial hooks.
	tcWarm, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", latTCPPort))
	tMust(t, err)
	_ = tcWarm.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = tcWarm.Read(rb)
	_ = tcWarm.Close()
	tMust(t, err)
	tAssert(t, latTCPSrv.tcpTargets.targets[0].ewmaRttUs.Load() > 0 || latTCPSrv.tcpTargets.targets[1].ewmaRttUs.Load() > 0, "real TCP dial must record positive EWMA RTT")
	latTCPSrv.tcpTargets.targets[0].ewmaRttUs.Store(60_000)
	latTCPSrv.tcpTargets.targets[1].ewmaRttUs.Store(1_000)
	tcpSlowHits, tcpFastHits := 0, 0
	for range 12 {
		tc, derr := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", latTCPPort))
		tMust(t, derr)
		_ = tc.SetReadDeadline(time.Now().Add(2 * time.Second))
		rn, rerr := tc.Read(rb)
		_ = tc.Close()
		tMust(t, rerr)
		if string(rb[:rn]) == "fast-tcp" {
			tcpFastHits++
		} else if string(rb[:rn]) == "slow-tcp" {
			tcpSlowHits++
		}
	}
	tAssert(t, tcpFastHits == 12 && tcpSlowHits == 0, "TCP latency strategy must concentrate on fast target (not round-robin): fast=%d slow=%d (fastAddr=%s)", tcpFastHits, tcpSlowHits, fastAddr)

	// 5. R7 (Unsupported balance strategy reports failure explicitly even when agent clock lags server watermark).
	var reported atomic.Bool
	badPort := pickFreePort(t, "tcp")
	badRule := guardRule{
		RuleID: 9114, ListenPort: badPort, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: fastTCP.Addr().(*net.TCPAddr).Port,
		Protocol: "tcp", Balance: "unsupported_strategy",
		BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: slowTCP.Addr().(*net.TCPAddr).Port}},
	}
	badKey := "rule:9114:0:" + itoa(badPort)
	futureServerIssuedAt := time.Now().UnixMilli() + 60_000
	hbRt.statusMu.Lock()
	delete(hbRt.statusReports, badKey)
	hbRt.statusLatest[badKey] = futureServerIssuedAt
	hbRt.statusMu.Unlock()
	startProtocolGuard(Config{PanelURL: "http://127.0.0.1:1"}, badRule)
	hbRt.statusMu.Lock()
	rep, okRep := hbRt.statusReports[badKey]
	delete(hbRt.statusReports, badKey)
	delete(hbRt.statusLatest, badKey)
	hbRt.statusMu.Unlock()
	if okRep && !rep.payload.IsRunning && rep.payload.IssuedAt >= futureServerIssuedAt && strings.Contains(rep.payload.Message, "unsupported_strategy") {
		reported.Store(true)
	}
	tAssert(t, reported.Load(), "unsupported balance strategy in Go Guard must report failure status without being dropped by clock skew: ok=%v rep=%+v", okRep, rep)

	// 6. F1 & F2 (Mid-session UDP blackhole failover after primary already replied once, WITHOUT replaying old req2).
	midPrim, err := net.ListenPacket("udp", "127.0.0.1:0")
	tMust(t, err)
	defer midPrim.Close()
	midBack, err := net.ListenPacket("udp", "127.0.0.1:0")
	tMust(t, err)
	defer midBack.Close()
	var primBlackholed atomic.Bool
	var midBackMu sync.Mutex
	var midBackSeen []string
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := midPrim.ReadFrom(buf)
			if rerr != nil {
				return
			}
			if primBlackholed.Load() {
				continue // silent drop mid-session!
			}
			_, _ = midPrim.WriteTo(append([]byte("prim:"), buf[:n]...), addr)
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := midBack.ReadFrom(buf)
			if rerr != nil {
				return
			}
			midBackMu.Lock()
			midBackSeen = append(midBackSeen, string(buf[:n]))
			midBackMu.Unlock()
			_, _ = midBack.WriteTo(append([]byte("mid-backup:"), buf[:n]...), addr)
		}
	}()
	midPort := pickFreePort(t, "udp")
	midRule := guardRule{
		RuleID: 9115, ListenPort: midPort, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: midPrim.LocalAddr().(*net.UDPAddr).Port,
		Protocol: "udp", Balance: "fallback", UDPExpectReply: true,
		BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: midBack.LocalAddr().(*net.UDPAddr).Port}},
	}
	startProtocolGuard(Config{}, midRule)
	t.Cleanup(func() { stopProtocolGuard(guardID(midRule)) })
	midCli, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", midPort))
	tMust(t, err)
	defer midCli.Close()
	_, err = midCli.Write([]byte("req1"))
	tMust(t, err)
	_ = midCli.SetReadDeadline(time.Now().Add(2 * time.Second))
	rn, err = midCli.Read(rb)
	tMust(t, err)
	tAssert(t, string(rb[:rn]) == "prim:req1", "initial mid-session packet must be served by primary, got %q", string(rb[:rn]))
	// Now silently blackhole primary on the SAME established client UDP session:
	// req2 is delivered to primary (never replayed to backup!); subsequent retries after timeout route to backup.
	primBlackholed.Store(true)
	_, err = midCli.Write([]byte("req2"))
	tMust(t, err)
	gotMidReply := ""
	for i := 3; i <= 30; i++ {
		time.Sleep(120 * time.Millisecond)
		_, err = midCli.Write([]byte(fmt.Sprintf("req%d", i)))
		tMust(t, err)
		_ = midCli.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
		if n, rerr := midCli.Read(rb); rerr == nil && n > 0 {
			gotMidReply = string(rb[:n])
			break
		}
	}
	tAssert(t, strings.HasPrefix(gotMidReply, "mid-backup:req") && gotMidReply != "mid-backup:req2",
		"mid-session blackhole must route subsequent request to backup without replaying req2, got %q", gotMidReply)
	midBackMu.Lock()
	replayedReq2 := slices.Contains(midBackSeen, "req2")
	midBackMu.Unlock()
	tAssert(t, !replayedReq2, "already-delivered req2 must NEVER be replayed to backup")

	// Half-open single-probe exclusion directly on BOTH tcpTargets and udpTargets pools!
	hoSrv := newProtocolGuardServer(guardRule{
		RuleID: 9116, ListenPort: 29116, TargetIP: "127.0.0.1", TargetPort: 10001, Balance: "latency",
		BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: 10002}},
	})
	defer hoSrv.close()
	for _, pair := range []struct {
		name string
		pool *guardTargetPool
	}{{"tcp", hoSrv.tcpTargets}, {"udp", hoSrv.udpTargets}} {
		pair.pool.targets[0].consecFailures.Store(1)
		pair.pool.targets[0].failedAtNs.Store(time.Now().Add(-10 * time.Second).UnixNano())
		tAssert(t, pair.pool.orderedTargetIndices("", nil)[0] == 0, "%s: unclaimed half-open target 0 should be probed first", pair.name)
		tAssert(t, pair.pool.tryClaimHalfOpenProbe(0), "%s: first caller claims half-open probe", pair.name)
		tAssert(t, !pair.pool.tryClaimHalfOpenProbe(0), "%s: second caller must not double-claim half-open probe", pair.name)
		tAssert(t, pair.pool.orderedTargetIndices("", nil)[0] == 1, "%s: concurrent caller must defer busy half-open target 0 behind healthy target 1", pair.name)
		pair.pool.releaseHalfOpenProbe(0)
		tAssert(t, pair.pool.orderedTargetIndices("", nil)[0] == 0, "%s: released half-open target 0 becomes probeable again", pair.name)
	}
}

func TestGoGuardLeastConnWeightedParityDualProtoAndSyncValidation(t *testing.T) {
	// 1. LeastConn aliases ("leastconn", "least_conn", "lc", "p2c") must select by pure (inFlight+1)/weight
	// rather than collapsing into RTT * (inFlight+1) / weight (which picks a congested low-RTT backend).
	for _, alias := range []string{"leastconn", "least_conn", "lc", "p2c"} {
		lcSrv := newProtocolGuardServer(guardRule{
			RuleID: 9201, ListenPort: 29201, TargetIP: "127.0.0.1", TargetPort: 10001, Balance: alias,
			BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: 10002}},
		})
		lcSrv.tcpTargets.targets[0].ewmaRttUs.Store(80_000) // 80ms RTT, idle
		lcSrv.tcpTargets.targets[0].inFlight.Store(0)
		lcSrv.tcpTargets.targets[1].ewmaRttUs.Store(1_000) // 1ms RTT, heavily congested
		lcSrv.tcpTargets.targets[1].inFlight.Store(20)
		got := lcSrv.tcpTargets.orderedTargetIndices("", nil)
		lcSrv.close()
		tAssert(t, len(got) == 2 && got[0] == 0, "strategy %q must prefer idle target 0 over congested low-RTT target 1: got=%v", alias, got)
	}
	// Weighted leastconn: target 0 (weight 3, inFlight 2 -> score 1000) beats target 1 (weight 1, inFlight 1 -> score 2000).
	wlcSrv := newProtocolGuardServer(guardRule{
		RuleID: 9202, ListenPort: 29202, TargetIP: "127.0.0.1", TargetPort: 10001, Balance: "LEASTCONN: 3, 1",
		BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: 10002}},
	})
	wlcSrv.tcpTargets.targets[0].ewmaRttUs.Store(5_000)
	wlcSrv.tcpTargets.targets[0].inFlight.Store(2)
	wlcSrv.tcpTargets.targets[1].ewmaRttUs.Store(1_000)
	wlcSrv.tcpTargets.targets[1].inFlight.Store(1)
	wlcOrder := wlcSrv.tcpTargets.orderedTargetIndices("", nil)
	wlcSrv.close()
	tAssert(t, len(wlcOrder) == 2 && wlcOrder[0] == 0, "weighted LEASTCONN: 3, 1 must rank target 0 ahead of target 1: got=%v", wlcOrder)

	// 2. Weighted round_robin must honor parsed weights via Weyl interleaving (matching Rust & eBPF).
	wrrSrv := newProtocolGuardServer(guardRule{
		RuleID: 9203, ListenPort: 29203, TargetIP: "127.0.0.1", TargetPort: 10001, Balance: "round_robin: 3, 1",
		BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: 10002}},
	})
	counts := [2]int{}
	for range 100 {
		counts[wrrSrv.tcpTargets.orderedTargetIndices("", nil)[0]]++
	}
	wrrSrv.close()
	tAssert(t, counts[0] >= 70 && counts[0] <= 80 && counts[1] >= 20 && counts[1] <= 30, "weighted round_robin: 3, 1 must split ~75/25, got=%v", counts)

	// 3. Dual-protocol ("both") Go Guard must keep TCP & UDP target health independent:
	// UDP failing over from primary A (closed UDP port) to backup B must NOT push healthy TCP traffic off primary A.
	tcpA, err := net.Listen("tcp", "127.0.0.1:0")
	tMust(t, err)
	defer tcpA.Close()
	tcpB, err := net.Listen("tcp", "127.0.0.1:0")
	tMust(t, err)
	defer tcpB.Close()
	serveTCPPrefix := func(ln net.Listener, prefix string) {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 256)
				n, _ := conn.Read(buf)
				if n > 0 {
					_, _ = conn.Write(append([]byte(prefix), buf[:n]...))
				}
			}(c)
		}
	}
	go serveTCPPrefix(tcpA, "ta:")
	go serveTCPPrefix(tcpB, "tb:")
	portA := tcpA.Addr().(*net.TCPAddr).Port
	portB := tcpB.Addr().(*net.TCPAddr).Port
	// Ensure UDP on portA is closed, while UDP on portB echoes "ub:".
	udpB, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", portB))
	if err != nil {
		// Retry portB on a port free for both TCP and UDP.
		_ = tcpB.Close()
		var okPair bool
		for range 16 {
			p := pickFreePort(t, "tcp")
			tl, terr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
			if terr != nil {
				continue
			}
			up, uerr := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", p))
			if uerr != nil {
				_ = tl.Close()
				continue
			}
			tcpB, udpB, portB, okPair = tl, up, p, true
			go serveTCPPrefix(tcpB, "tb:")
			break
		}
		tAssert(t, okPair, "failed to allocate paired TCP+UDP port for target B")
	}
	defer udpB.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, rerr := udpB.ReadFrom(buf)
			if rerr != nil {
				return
			}
			_, _ = udpB.WriteTo(append([]byte("ub:"), buf[:n]...), addr)
		}
	}()
	dualPort := pickFreePort(t, "tcp")
	dualRule := guardRule{
		RuleID: 9204, ListenPort: dualPort, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: portA, Protocol: "both", Balance: "fallback",
		BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: portB}},
	}
	startProtocolGuard(Config{}, dualRule)
	t.Cleanup(func() { stopProtocolGuard(guardID(dualRule)) })
	tcpReq := func(payload string) string {
		t.Helper()
		c, derr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", dualPort), 2*time.Second)
		tMust(t, derr)
		defer c.Close()
		_, derr = c.Write([]byte(payload))
		tMust(t, derr)
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 128)
		n, rerr := c.Read(buf)
		tMust(t, rerr)
		return string(buf[:n])
	}
	protocolGuardMu.Lock()
	dualSrv := protocolGuards[guardID(dualRule)]
	protocolGuardMu.Unlock()
	tAssert(t, dualSrv != nil, "dual-protocol Go Guard failed to start")
	tAssert(t, tcpReq("init") == "ta:init", "initial TCP must hit primary A")
	uc, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", dualPort))
	tMust(t, err)
	defer uc.Close()
	_, err = uc.Write([]byte("ping-1"))
	tMust(t, err)
	for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); time.Sleep(15 * time.Millisecond) {
		if dualSrv.udpTargets.targets[0].consecFailures.Load() > 0 {
			break
		}
	}
	tAssert(t, dualSrv.udpTargets.targets[0].consecFailures.Load() > 0, "UDP ECONNREFUSED must mark UDP target 0 failed")
	_, err = uc.Write([]byte("ping-2"))
	tMust(t, err)
	_ = uc.SetReadDeadline(time.Now().Add(2 * time.Second))
	ubuf := make([]byte, 128)
	un, err := uc.Read(ubuf)
	tMust(t, err)
	tAssert(t, string(ubuf[:un]) == "ub:ping-2", "subsequent UDP packet must fail over to backup B, got %q", string(ubuf[:un]))
	tAssert(t, tcpReq("after-udp-fail") == "ta:after-udp-fail", "TCP must stay on healthy primary A after UDP failover")

	// 4. Go fallback syncProtocolGuards must reject invalid balance strategy BEFORE backend readiness
	// and WITHOUT disrupting healthy guards sharing a port.
	prevRust := rustDataplane.enabled.Swap(false)
	t.Cleanup(func() { rustDataplane.enabled.Store(prevRust) })
	unreadyBackendPort := pickFreePort(t, "tcp")
	badListenPort := pickFreePort(t, "tcp")
	badUnready := guardRule{
		RuleID: 9205, ListenPort: badListenPort, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: unreadyBackendPort,
		BackendPort: unreadyBackendPort, BackendForwardType: "realm",
		Protocol: "tcp", Balance: "bogus_go_fallback_algo",
		BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: portB}},
	}
	badKey := "rule:9205:0:" + itoa(badListenPort)
	hbRt.statusMu.Lock()
	delete(hbRt.statusReports, badKey)
	delete(hbRt.statusLatest, badKey)
	hbRt.statusMu.Unlock()
	t.Cleanup(func() {
		hbRt.statusMu.Lock()
		delete(hbRt.statusReports, badKey)
		delete(hbRt.statusLatest, badKey)
		hbRt.statusMu.Unlock()
		syncProtocolGuards(Config{}, nil)
	})
	syncProtocolGuards(Config{PanelURL: "http://127.0.0.1:1"}, []guardRule{badUnready})
	hbRt.statusMu.Lock()
	rep, okRep := hbRt.statusReports[badKey]
	hbRt.statusMu.Unlock()
	tAssert(t, okRep && !rep.payload.IsRunning && strings.Contains(rep.payload.Message, "bogus_go_fallback_algo"),
		"Go fallback syncProtocolGuards must report unsupported balance even when backend is not ready: ok=%v rep=%+v", okRep, rep)

	// 4b. Go fallback syncProtocolGuards must NOT stop a healthy running guard on port P when an invalid-balance rule also targets port P.
	healthyPort := pickFreePort(t, "tcp")
	healthyRule := guardRule{
		RuleID: 9206, ListenPort: healthyPort, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: portA, Protocol: "tcp", Balance: "fallback",
	}
	conflictingBad := guardRule{
		RuleID: 9207, ListenPort: healthyPort, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: portB, Protocol: "tcp", Balance: "bogus_conflict_algo",
		BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: portA}},
	}
	conflictBadKey := "rule:9207:0:" + itoa(healthyPort)
	hbRt.statusMu.Lock()
	delete(hbRt.statusReports, conflictBadKey)
	delete(hbRt.statusLatest, conflictBadKey)
	hbRt.statusMu.Unlock()
	t.Cleanup(func() {
		hbRt.statusMu.Lock()
		delete(hbRt.statusReports, conflictBadKey)
		delete(hbRt.statusLatest, conflictBadKey)
		hbRt.statusMu.Unlock()
	})
	syncProtocolGuards(Config{PanelURL: "http://127.0.0.1:1"}, []guardRule{healthyRule})
	protocolGuardMu.Lock()
	origHealthy := protocolGuards[guardID(healthyRule)]
	protocolGuardMu.Unlock()
	tAssert(t, origHealthy != nil && origHealthy.tcpLn != nil, "healthy guard failed to start on port %d", healthyPort)
	syncProtocolGuards(Config{PanelURL: "http://127.0.0.1:1"}, []guardRule{healthyRule, conflictingBad})
	protocolGuardMu.Lock()
	stillAlive := protocolGuards[guardID(healthyRule)]
	protocolGuardMu.Unlock()
	tAssert(t, stillAlive == origHealthy && stillAlive.tcpLn != nil, "invalid-balance rule on port %d must NOT disrupt existing healthy guard", healthyPort)
	hbRt.statusMu.Lock()
	conflictRep, okConflictRep := hbRt.statusReports[conflictBadKey]
	hbRt.statusMu.Unlock()
	tAssert(t, okConflictRep && !conflictRep.payload.IsRunning && strings.Contains(conflictRep.payload.Message, "bogus_conflict_algo"),
		"conflicting invalid-balance rule must report failure: ok=%v rep=%+v", okConflictRep, conflictRep)
	// Updating the healthy rule itself to an unsupported balance must stop the stale guard and report failure.
	healthyNowBad := healthyRule
	healthyNowBad.Balance = "bogus_updated_algo"
	healthyNowBad.BackupTargets = []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: portB}}
	healthyNowBadKey := "rule:9206:0:" + itoa(healthyPort)
	hbRt.statusMu.Lock()
	delete(hbRt.statusReports, healthyNowBadKey)
	delete(hbRt.statusLatest, healthyNowBadKey)
	hbRt.statusMu.Unlock()
	t.Cleanup(func() {
		hbRt.statusMu.Lock()
		delete(hbRt.statusReports, healthyNowBadKey)
		delete(hbRt.statusLatest, healthyNowBadKey)
		hbRt.statusMu.Unlock()
	})
	syncProtocolGuards(Config{PanelURL: "http://127.0.0.1:1"}, []guardRule{healthyNowBad})
	protocolGuardMu.Lock()
	afterBadUpdate := protocolGuards[guardID(healthyRule)]
	protocolGuardMu.Unlock()
	tAssert(t, afterBadUpdate == nil, "updating running guard to unsupported balance must stop stale guard")
	hbRt.statusMu.Lock()
	updRep, okUpdRep := hbRt.statusReports[healthyNowBadKey]
	hbRt.statusMu.Unlock()
	tAssert(t, okUpdRep && !updRep.payload.IsRunning && strings.Contains(updRep.payload.Message, "bogus_updated_algo"),
		"updating running guard to unsupported balance must report failure: ok=%v rep=%+v", okUpdRep, updRep)

	// 5. Legacy normalizeFailoverSpec must accept leastconn / lc / p2c / rr / least_latency / rtt / ewma consistently.
	for _, alias := range []string{"leastconn", "lc", "p2c", "rr", "least_latency", "rtt", "ewma", "LEASTCONN: 2, 1"} {
		got := normalizeFailoverSpec(failoverSpec{Strategy: alias}).Strategy
		tAssert(t, got == "round_robin", "normalizeFailoverSpec(%q) must map to round_robin, got %q", alias, got)
	}
}

func TestAudit3GoGuardF2NoReplayOneWaySlowBackendAndOptInFallback(t *testing.T) {
	type udpSink struct {
		port   int
		mu     sync.Mutex
		seen   []string
		silent atomic.Bool
		close  func()
	}
	startSink := func(prefix string, silent bool, delay time.Duration) *udpSink {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		tMust(t, err)
		s := &udpSink{port: pc.LocalAddr().(*net.UDPAddr).Port, close: func() { _ = pc.Close() }}
		s.silent.Store(silent)
		go func() {
			buf := make([]byte, 2048)
			for {
				n, addr, rerr := pc.ReadFrom(buf)
				if rerr != nil {
					return
				}
				msg := string(buf[:n])
				s.mu.Lock()
				s.seen = append(s.seen, msg)
				s.mu.Unlock()
				if !s.silent.Load() {
					if delay > 0 {
						time.Sleep(delay)
					}
					_, _ = pc.WriteTo([]byte(prefix+":"+msg), addr)
				}
			}
		}()
		t.Cleanup(s.close)
		return s
	}

	// Start all default-mode (UDPExpectReply: false) cases concurrently so one ~1.8s wait covers all of them
	// against the real production protocolGuardUDPProbeTimeout (1500ms).
	type oneWayCase struct {
		strat string
		srv   *protocolGuardServer
		a, b  *udpSink
		cli   net.Conn
		port  int
	}
	var cases []oneWayCase
	for i, strat := range []string{"fallback", "round_robin", "ip_hash"} {
		a, b := startSink("a", true, 0), startSink("b", true, 0)
		lp := pickFreePort(t, "udp")
		rule := guardRule{
			RuleID: 9500 + i, ListenPort: lp, BindAddress: "127.0.0.1",
			TargetIP: "127.0.0.1", TargetPort: a.port, Protocol: "udp", Balance: strat,
			BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: b.port}},
		}
		startProtocolGuard(Config{}, rule)
		t.Cleanup(func() { stopProtocolGuard(guardID(rule)) })
		protocolGuardMu.Lock()
		srv := protocolGuards[guardID(rule)]
		protocolGuardMu.Unlock()
		tAssert(t, srv != nil && srv.udpConn != nil, "F2 (%s) guard failed to start", strat)
		cli, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", lp))
		tMust(t, err)
		t.Cleanup(func() { _ = cli.Close() })
		cases = append(cases, oneWayCase{strat: strat, srv: srv, a: a, b: b, cli: cli, port: lp})
	}

	// Slow backend replying AFTER protocolGuardUDPProbeTimeout (1750ms > 1500ms).
	slowPrimary := startSink("slow", false, 1750*time.Millisecond)
	slowBackup := startSink("backup", false, 0)
	slowPort := pickFreePort(t, "udp")
	slowRule := guardRule{
		RuleID: 9510, ListenPort: slowPort, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: slowPrimary.port, Protocol: "udp", Balance: "fallback",
		BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: slowBackup.port}},
	}
	startProtocolGuard(Config{}, slowRule)
	t.Cleanup(func() { stopProtocolGuard(guardID(slowRule)) })
	protocolGuardMu.Lock()
	slowSrv := protocolGuards[guardID(slowRule)]
	protocolGuardMu.Unlock()
	tAssert(t, slowSrv != nil && slowSrv.udpConn != nil, "F2 slow guard failed to start")
	slowCli, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", slowPort))
	tMust(t, err)
	t.Cleanup(func() { _ = slowCli.Close() })

	// Opt-in F1/F2 fallback with UDPExpectReply=true: silent primary switches subsequent requests without replay.
	optPrimary := startSink("optp", true, 0)
	optBackup := startSink("optb", false, 0)
	optPort := pickFreePort(t, "udp")
	optRule := guardRule{
		RuleID: 9511, ListenPort: optPort, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: optPrimary.port, Protocol: "udp", Balance: "fallback",
		UDPExpectReply: true,
		BackupTargets:  []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: optBackup.port}},
	}
	startProtocolGuard(Config{}, optRule)
	t.Cleanup(func() { stopProtocolGuard(guardID(optRule)) })
	protocolGuardMu.Lock()
	optSrv := protocolGuards[guardID(optRule)]
	protocolGuardMu.Unlock()
	tAssert(t, optSrv != nil && optSrv.udpConn != nil, "F1/F2 opt-in guard failed to start")
	optCli, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", optPort))
	tMust(t, err)
	t.Cleanup(func() { _ = optCli.Close() })

	// Opt-in F1/F2 fallback with UDPExpectReply=true (mid-session silence after initial healthy reply).
	midPrimary := startSink("midp", false, 0)
	midBackup := startSink("midb", false, 0)
	midPort := pickFreePort(t, "udp")
	midRule := guardRule{
		RuleID: 9512, ListenPort: midPort, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: midPrimary.port, Protocol: "udp", Balance: "fallback",
		UDPExpectReply: true,
		BackupTargets:  []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: midBackup.port}},
	}
	startProtocolGuard(Config{}, midRule)
	t.Cleanup(func() { stopProtocolGuard(guardID(midRule)) })
	protocolGuardMu.Lock()
	midSrv := protocolGuards[guardID(midRule)]
	protocolGuardMu.Unlock()
	tAssert(t, midSrv != nil && midSrv.udpConn != nil, "F1/F2 mid-session opt-in guard failed to start")
	midCli, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", midPort))
	tMust(t, err)
	t.Cleanup(func() { _ = midCli.Close() })
	_, err = midCli.Write([]byte("warm-1"))
	tMust(t, err)
	warmBuf := make([]byte, 128)
	_ = midCli.SetReadDeadline(time.Now().Add(1 * time.Second))
	wn, werr := midCli.Read(warmBuf)
	tMust(t, werr)
	tAssert(t, string(warmBuf[:wn]) == "midp:warm-1", "mid-session warm reply mismatch: %q", string(warmBuf[:wn]))
	midPrimary.silent.Store(true)

	// Send initial datagrams across all cases concurrently.
	_, err = slowCli.Write([]byte("slow-job"))
	tMust(t, err)
	for _, c := range cases {
		_, err = c.cli.Write([]byte("ow-0"))
		tMust(t, err)
	}
	// Continuously retry on opt-in fallback clients past 1500ms while waiting for slowCli reply.
	optDone := make(chan string, 1)
	go func() {
		rb := make([]byte, 128)
		for seq := range 25 {
			_, _ = optCli.Write([]byte(fmt.Sprintf("opt-%d", seq)))
			_ = optCli.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
			if n, rerr := optCli.Read(rb); rerr == nil && strings.HasPrefix(string(rb[:n]), "optb:opt-") {
				optDone <- string(rb[:n])
				return
			}
		}
		optDone <- ""
	}()
	midDone := make(chan string, 1)
	go func() {
		rb := make([]byte, 128)
		for seq := range 25 {
			_, _ = midCli.Write([]byte(fmt.Sprintf("mid-%d", seq)))
			_ = midCli.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
			if n, rerr := midCli.Read(rb); rerr == nil && strings.HasPrefix(string(rb[:n]), "midb:mid-") {
				midDone <- string(rb[:n])
				return
			}
		}
		midDone <- ""
	}()

	// Slow backend MUST reply after >1500ms without failing over or duplicating to backup.
	slowBuf := make([]byte, 128)
	_ = slowCli.SetReadDeadline(time.Now().Add(4 * time.Second))
	sn, serr := slowCli.Read(slowBuf)
	tMust(t, serr)
	tAssert(t, string(slowBuf[:sn]) == "slow:slow-job", "F2 slow backend must deliver delayed reply, got %q", string(slowBuf[:sn]))
	slowBackup.mu.Lock()
	slowBackupCount := len(slowBackup.seen)
	slowBackup.mu.Unlock()
	tAssert(t, slowBackupCount == 0, "F2 slow backend must never duplicate request to backup, saw %d", slowBackupCount)
	tAssert(t, slowSrv.udpTargets.targets[0].consecFailures.Load() == 0, "F2 slow backend must keep primary healthy")

	// Send a second one-way datagram AFTER protocolGuardUDPProbeTimeout has elapsed.
	for _, c := range cases {
		_, err = c.cli.Write([]byte("ow-1"))
		tMust(t, err)
	}
	time.Sleep(150 * time.Millisecond)
	for _, c := range cases {
		tAssert(t, c.srv.udpTargets.targets[0].consecFailures.Load() == 0 && c.srv.udpTargets.targets[1].consecFailures.Load() == 0,
			"F2 (%s): one-way UDP datagrams must NOT mark targets failed", c.strat)
		c.a.mu.Lock()
		aSeen := slices.Clone(c.a.seen)
		c.a.mu.Unlock()
		c.b.mu.Lock()
		bSeen := slices.Clone(c.b.seen)
		c.b.mu.Unlock()
		tAssert(t, len(aSeen)+len(bSeen) == 2 && (len(aSeen) == 2 || len(bSeen) == 2),
			"F2 (%s): one-way datagrams must be delivered once without replay (a=%v b=%v)", c.strat, aSeen, bSeen)
	}

	// Verify opt-in UDPExpectReply=true failed over cleanly without replaying already-delivered packets.
	optReply := <-optDone
	tAssert(t, strings.HasPrefix(optReply, "optb:opt-"), "F1/F2 opt-in fallback must fail over to backup, got %q", optReply)
	tAssert(t, optSrv.udpTargets.targets[0].consecFailures.Load() > 0, "opt-in fallback silent primary must record failure")
	optPrimary.mu.Lock()
	pSeen := slices.Clone(optPrimary.seen)
	optPrimary.mu.Unlock()
	optBackup.mu.Lock()
	bSeen := slices.Clone(optBackup.seen)
	optBackup.mu.Unlock()
	for _, m := range bSeen {
		tAssert(t, !slices.Contains(pSeen, m), "F2: opt-in fallback must NEVER replay already-delivered datagram %q (primary=%v backup=%v)", m, pSeen, bSeen)
	}
	midReply := <-midDone
	tAssert(t, strings.HasPrefix(midReply, "midb:mid-"), "F1/F2 mid-session opt-in fallback must fail over to backup, got %q", midReply)
	tAssert(t, midSrv.udpTargets.targets[0].consecFailures.Load() > 0, "mid-session silent primary must record failure")
	midPrimary.mu.Lock()
	mpSeen := slices.Clone(midPrimary.seen)
	midPrimary.mu.Unlock()
	midBackup.mu.Lock()
	mbSeen := slices.Clone(midBackup.seen)
	midBackup.mu.Unlock()
	for _, m := range mbSeen {
		tAssert(t, !slices.Contains(mpSeen, m), "F2: mid-session opt-in fallback must NEVER replay already-delivered datagram %q (primary=%v backup=%v)", m, mpSeen, mbSeen)
	}

	// Verify one-way fallback (UDPExpectReply=false) updates activeIdx to healthy backup after primary ECONNREFUSED,
	// so new one-way clients stay sticky on backup without replaying already-delivered datagrams.
	closedPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	tMust(t, err)
	closedPort := closedPC.LocalAddr().(*net.UDPAddr).Port
	_ = closedPC.Close()
	stickyBackup := startSink("sticky-b", true, 0)
	stickyPort := pickFreePort(t, "udp")
	stickyRule := guardRule{
		RuleID: 9513, ListenPort: stickyPort, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: closedPort, Protocol: "udp", Balance: "fallback",
		BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: stickyBackup.port}},
	}
	startProtocolGuard(Config{}, stickyRule)
	t.Cleanup(func() { stopProtocolGuard(guardID(stickyRule)) })
	protocolGuardMu.Lock()
	stickySrv := protocolGuards[guardID(stickyRule)]
	protocolGuardMu.Unlock()
	tAssert(t, stickySrv != nil && stickySrv.udpConn != nil, "F2 sticky fallback guard failed to start")
	stickyCli1, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", stickyPort))
	tMust(t, err)
	t.Cleanup(func() { _ = stickyCli1.Close() })
	_, err = stickyCli1.Write([]byte("refused-pkt"))
	tMust(t, err)
	for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); time.Sleep(15 * time.Millisecond) {
		if stickySrv.udpTargets.targets[0].consecFailures.Load() > 0 {
			break
		}
	}
	tAssert(t, stickySrv.udpTargets.targets[0].consecFailures.Load() == 1,
		"F2: single ECONNREFUSED session must record exactly 1 failure (no double-counting), got %d",
		stickySrv.udpTargets.targets[0].consecFailures.Load())
	stickyBackup.mu.Lock()
	tAssert(t, len(stickyBackup.seen) == 0, "F2: refused-pkt must NOT be replayed to backup, got %v", stickyBackup.seen)
	stickyBackup.mu.Unlock()
	// Second one-way packet switches to healthy backup and promotes activeIdx=1 even without a reply.
	_, err = stickyCli1.Write([]byte("backup-oneway-1"))
	tMust(t, err)
	for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); time.Sleep(15 * time.Millisecond) {
		stickyBackup.mu.Lock()
		n := len(stickyBackup.seen)
		stickyBackup.mu.Unlock()
		if n >= 1 {
			break
		}
	}
	tAssert(t, stickySrv.udpTargets.activeIdx.Load() == 1,
		"F2: one-way fallback switching to healthy backup must promote activeIdx=1, got %d",
		stickySrv.udpTargets.activeIdx.Load())
	// Even after primary cooldown expires, a fresh one-way client stays sticky on healthy backup (activeIdx=1).
	stickySrv.udpTargets.targets[0].failedAtNs.Store(time.Now().Add(-10 * time.Second).UnixNano())
	stickyCli2, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", stickyPort))
	tMust(t, err)
	t.Cleanup(func() { _ = stickyCli2.Close() })
	_, err = stickyCli2.Write([]byte("backup-oneway-2"))
	tMust(t, err)
	for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); time.Sleep(15 * time.Millisecond) {
		stickyBackup.mu.Lock()
		n := len(stickyBackup.seen)
		stickyBackup.mu.Unlock()
		if n >= 2 {
			break
		}
	}
	stickyBackup.mu.Lock()
	tAssert(t, slices.Equal(stickyBackup.seen, []string{"backup-oneway-1", "backup-oneway-2"}),
		"F2: sticky backup must receive subsequent one-way packets without flapping, got %v", stickyBackup.seen)
	stickyBackup.mu.Unlock()
}

func TestAudit3GoGuardF8UDPHalfOpenSingleProbeExclusion(t *testing.T) {
	silentPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	tMust(t, err)
	defer silentPC.Close()
	silentPort := silentPC.LocalAddr().(*net.UDPAddr).Port
	var silentMu sync.Mutex
	var silentSeen []string
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, rerr := silentPC.ReadFrom(buf)
			if rerr != nil {
				return
			}
			silentMu.Lock()
			silentSeen = append(silentSeen, string(buf[:n]))
			silentMu.Unlock()
		}
	}()

	healthyPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	tMust(t, err)
	defer healthyPC.Close()
	healthyPort := healthyPC.LocalAddr().(*net.UDPAddr).Port
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := healthyPC.ReadFrom(buf)
			if rerr != nil {
				return
			}
			_, _ = healthyPC.WriteTo(append([]byte("healthy:"), buf[:n]...), addr)
		}
	}()

	lp := pickFreePort(t, "udp")
	rule := guardRule{
		RuleID: 9520, ListenPort: lp, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: silentPort, Protocol: "udp", Balance: "latency",
		BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: healthyPort}},
	}
	startProtocolGuard(Config{}, rule)
	t.Cleanup(func() { stopProtocolGuard(guardID(rule)) })
	protocolGuardMu.Lock()
	srv := protocolGuards[guardID(rule)]
	protocolGuardMu.Unlock()
	tAssert(t, srv != nil && srv.udpConn != nil, "F8 UDP latency guard failed to start")

	// Backdate a failure on target 0 so cooldown has elapsed -> target 0 is half-open, target 1 is healthy.
	srv.udpTargets.targets[0].consecFailures.Store(1)
	srv.udpTargets.targets[0].failedAtNs.Store(time.Now().Add(-10 * time.Second).UnixNano())
	srv.udpTargets.targets[1].ewmaRttUs.Store(1000)

	// Client 1 enters first and claims the single in-flight half-open UDP probe on silent target 0.
	c1, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", lp))
	tMust(t, err)
	defer c1.Close()
	_, err = c1.Write([]byte("probe-1"))
	tMust(t, err)
	for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); time.Sleep(10 * time.Millisecond) {
		if srv.udpTargets.targets[0].probeInFlight.Load() {
			break
		}
	}
	tAssert(t, srv.udpTargets.targets[0].probeInFlight.Load(), "F8: first UDP client must claim half-open probeInFlight on udpTargets[0]")

	// Concurrent new UDP clients arriving while probe-1 is still in flight MUST route to healthy target 1.
	for i := 2; i <= 4; i++ {
		ci, derr := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", lp))
		tMust(t, derr)
		msg := fmt.Sprintf("concurrent-%d", i)
		_, derr = ci.Write([]byte(msg))
		tMust(t, derr)
		rb := make([]byte, 128)
		_ = ci.SetReadDeadline(time.Now().Add(1 * time.Second))
		n, rerr := ci.Read(rb)
		_ = ci.Close()
		tMust(t, rerr)
		tAssert(t, string(rb[:n]) == "healthy:"+msg, "F8: concurrent UDP client %d must route to healthy backend while probe is in flight, got %q", i, string(rb[:n]))
	}
	silentMu.Lock()
	gotSilent := slices.Clone(silentSeen)
	silentMu.Unlock()
	tAssert(t, len(gotSilent) == 1 && gotSilent[0] == "probe-1",
		"F8: recovering silent UDP target must receive ONLY the single half-open probe, got %v", gotSilent)

	// No reply contract: a successful one-way probe releases the claim and ends cooldown.
	for dl := time.Now().Add(3 * time.Second); time.Now().Before(dl); time.Sleep(25 * time.Millisecond) {
		if !srv.udpTargets.targets[0].probeInFlight.Load() && srv.udpTargets.targets[0].consecFailures.Load() == 0 {
			break
		}
	}
	tAssert(t, !srv.udpTargets.targets[0].probeInFlight.Load(), "F8: timed-out UDP probe must release probeInFlight")
	tAssert(t, srv.udpTargets.targets[0].consecFailures.Load() == 0,
		"F8: one-way probe without socket errors must clear failures, got %d",
		srv.udpTargets.targets[0].consecFailures.Load())

	// Also verify live recovery clears probeInFlight and resets consecFailures to 0 when the probed backend replies.
	recPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	tMust(t, err)
	defer recPC.Close()
	recPort := recPC.LocalAddr().(*net.UDPAddr).Port
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := recPC.ReadFrom(buf)
			if rerr != nil {
				return
			}
			_, _ = recPC.WriteTo(append([]byte("recovered:"), buf[:n]...), addr)
		}
	}()
	recLP := pickFreePort(t, "udp")
	recRule := guardRule{
		RuleID: 9521, ListenPort: recLP, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: recPort, Protocol: "udp", Balance: "latency",
		BackupTargets: []guardBackupTarget{{TargetIP: "127.0.0.1", TargetPort: healthyPort}},
	}
	startProtocolGuard(Config{}, recRule)
	t.Cleanup(func() { stopProtocolGuard(guardID(recRule)) })
	protocolGuardMu.Lock()
	recSrv := protocolGuards[guardID(recRule)]
	protocolGuardMu.Unlock()
	tAssert(t, recSrv != nil && recSrv.udpConn != nil, "F8 recovery guard failed to start")
	recSrv.udpTargets.targets[0].consecFailures.Store(1)
	recSrv.udpTargets.targets[0].failedAtNs.Store(time.Now().Add(-10 * time.Second).UnixNano())
	recSrv.udpTargets.targets[1].ewmaRttUs.Store(1000)
	recCli, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", recLP))
	tMust(t, err)
	defer recCli.Close()
	_, err = recCli.Write([]byte("heal"))
	tMust(t, err)
	rb := make([]byte, 128)
	_ = recCli.SetReadDeadline(time.Now().Add(2 * time.Second))
	rn, rerr := recCli.Read(rb)
	tMust(t, rerr)
	tAssert(t, string(rb[:rn]) == "recovered:heal", "F8 recovery reply mismatch: %q", string(rb[:rn]))
	tAssert(t, !recSrv.udpTargets.targets[0].probeInFlight.Load() && recSrv.udpTargets.targets[0].consecFailures.Load() == 0,
		"F8: successful UDP probe reply must clear probeInFlight and reset consecFailures to 0")
}

func TestAudit3F4SplitGostGuardAndIPHashByteParity(t *testing.T) {
	// 1. F4: parseGostTrafficSnapshotWithGuards sums guarded TCP (127.0.0.1:gPort) + direct UDP (:sourcePort).
	snapshotJSON := []byte(`{
		"services": [
			{
				"name": "jf-77-tcp",
				"addr": "127.0.0.1:41077",
				"metadata": {"enableStats": true, "observer.resetTraffic": false},
				"listener": {"type": "tcp"},
				"status": {"createTime": 1001, "state": "running", "stats": {"inputBytes": 1200, "outputBytes": 3400, "totalConns": 4}}
			},
			{
				"name": "jf-77-udp",
				"addr": ":20077",
				"metadata": {"enableStats": true, "observer.resetTraffic": false},
				"listener": {"type": "udp"},
				"status": {"createTime": 1002, "state": "running", "stats": {"inputBytes": 500, "outputBytes": 600, "totalConns": 2}}
			}
		]
	}`)
	states := []localRuleState{{RuleID: 77, Port: "20077", Protocol: "both", ForwardType: "gost"}}
	guards := []guardRule{{RuleID: 77, ListenPort: 20077, BackendPort: 41077, BackendForwardType: "gost", Protocol: "tcp", TargetIP: "127.0.0.1", TargetPort: 41077}}
	got, err := parseGostTrafficSnapshotWithGuards(snapshotJSON, states, "ep-1", guards)
	tMust(t, err)
	sample, ok := got["20077"]
	tAssert(t, ok && sample.counters.In == 1700 && sample.counters.Out == 4000 && sample.counters.Connections == 6,
		"F4: split GOST both traffic must sum guarded TCP + direct UDP, got ok=%v sample=%+v", ok, sample)

	// 2. F4: gostActionListenReady requires TCP on gPort AND UDP on sourcePort for guarded GOST both.
	gostAct := action{
		Op: "apply", RuleID: 77, ForwardType: "gost", Protocol: "both", SourcePort: 20077,
		PortForward: &PortForwardSpec{Tool: "gost", Protocol: "both", ListenPort: 41077, BindIP: "127.0.0.1", TargetHost: "198.51.100.1", TargetPort: 80},
	}
	readyBoth := &localRuntimeReadiness{
		gostRuntimeReady: true,
		gostRuntimePorts: map[int]bool{41077: true, 20077: true},
		gostRuntimePortProtocols: map[int]map[string]bool{
			41077: {"tcp": true},
			20077: {"udp": true},
		},
		listenSnapshot: &runtimeListenSnapshot{
			usable:   true,
			tcpPorts: map[int][]string{41077: {"gost"}},
			udpPorts: map[int][]string{20077: {"gost"}},
		},
	}
	missingUDP := &localRuntimeReadiness{
		gostRuntimeReady: true,
		gostRuntimePorts: map[int]bool{41077: true},
		gostRuntimePortProtocols: map[int]map[string]bool{
			41077: {"tcp": true},
		},
		listenSnapshot: &runtimeListenSnapshot{
			usable:   true,
			tcpPorts: map[int][]string{41077: {"gost"}},
			udpPorts: map[int][]string{},
		},
	}
	tAssert(t, gostActionListenReady(readyBoth, gostAct), "F4: split GOST both must be ready when TCP is on gPort and UDP is on sourcePort")
	tAssert(t, !gostActionListenReady(missingUDP, gostAct), "F4: split GOST both must NOT be ready when UDP on sourcePort is missing")

	// 3. F4: stopObsoleteProtocolGuardsBeforeActions releases legacy 'both' Guard UDP socket when migrating to TCP-only Guard.
	migPort := pickFreePort(t, "udp")
	legacyBoth := guardRule{
		RuleID: 9530, ListenPort: migPort, BindAddress: "127.0.0.1",
		TargetIP: "127.0.0.1", TargetPort: 41530, BackendPort: 41530, BackendForwardType: "gost", Protocol: "both",
	}
	newTCPOnly := legacyBoth
	newTCPOnly.Protocol = "tcp"
	startProtocolGuard(Config{}, legacyBoth)
	t.Cleanup(func() { stopProtocolGuard(guardID(legacyBoth)) })
	protocolGuardMu.Lock()
	beforeMig := protocolGuards[guardID(legacyBoth)]
	protocolGuardMu.Unlock()
	tAssert(t, beforeMig != nil && beforeMig.udpConn != nil, "legacy both Guard must bind UDP before migration")
	stopObsoleteProtocolGuardsBeforeActions([]guardRule{newTCPOnly}, []action{{
		Op: "apply", RuleID: 9530, ForwardType: "gost", Protocol: "both", SourcePort: migPort,
		PortForward: &PortForwardSpec{Tool: "gost", Protocol: "both", ListenPort: 41530, BindIP: "127.0.0.1", TargetHost: "198.51.100.1", TargetPort: 80},
	}})
	protocolGuardMu.Lock()
	afterMig := protocolGuards[guardID(legacyBoth)]
	protocolGuardMu.Unlock()
	tAssert(t, afterMig == nil, "F4: migrating guarded GOST both rule to TCP-only Guard must stop legacy both Guard before GOST binds UDP")

	// 4. Canonical IP-byte FNV-1a parity between Go Guard and Rust dataplane.
	addrs := make([]string, 16)
	for i := range 16 {
		addrs[i] = fmt.Sprintf("127.0.0.1:%d", 10000+i)
	}
	pool := newGuardTargetPool(addrs, "ip_hash")
	idxV4 := pool.selectStartIndex("198.51.100.10")
	idxMapped := pool.selectStartIndex("::ffff:198.51.100.10")
	tAssert(t, idxV4 == idxMapped, "IPv4 and IPv4-mapped IPv6 must hash identically: %d vs %d", idxV4, idxMapped)
	idxV6Short := pool.selectStartIndex("2001:db8::1")
	idxV6Full := pool.selectStartIndex("2001:0db8:0000:0000:0000:0000:0000:0001")
	tAssert(t, idxV6Short == idxV6Full, "short and full IPv6 must hash identically: %d vs %d", idxV6Short, idxV6Full)
	// Exact FNV-1a over raw bytes of 198.51.100.10 matching Rust dataplane::guard::FailoverTargets::hash_ip.
	wantHash := uint64(0xcbf29ce484222325)
	for _, b := range []byte{198, 51, 100, 10} {
		wantHash = (wantHash ^ uint64(b)) * 0x100000001b3
	}
	tAssert(t, idxV4 == int(wantHash%16), "Go ip_hash index %d must match Rust raw-byte FNV-1a index %d", idxV4, int(wantHash%16))

	// 5. F1/F2: Fallback markTargetFailed advances activeIdx to healthy backup so a periodic client retry
	// arriving AFTER primary's initial cooldown expires still routes to healthy backup instead of dead primary.
	fbPool := newGuardTargetPool([]string{"127.0.0.1:20001", "127.0.0.1:20002"}, "fallback")
	tAssert(t, fbPool.activeIdx.Load() == 0, "initial fallback activeIdx must be 0")
	fbPool.markTargetFailed(0)
	tAssert(t, fbPool.activeIdx.Load() == 1, "F1: fallback markTargetFailed(0) must advance activeIdx to healthy backup 1, got %d", fbPool.activeIdx.Load())
	// Expire primary's cooldown (making target 0 half-open) before the next request arrives.
	fbPool.targets[0].failedAtNs.Store(time.Now().Add(-10 * time.Second).UnixNano())
	ordAfterCooldown := fbPool.orderedTargetIndices("198.51.100.10", nil)
	tAssert(t, len(ordAfterCooldown) == 2 && ordAfterCooldown[0] == 1,
		"F1: retry arriving after primary cooldown expires must still select healthy backup 1 first, got %v", ordAfterCooldown)

	// 6. F7: collectSharedRuntimeReadyTunnelPortsForAction verifies live Realm endpoints against the sync action's
	// DESIRED ManagedConfigs (not the rolled-back on-disk file), so a protocol upgrade (tcp->both) that failed to bind
	// UDP and rolled back to TCP-only is excluded from readyPorts while unchanged healthy ports stay ready.
	tmpDir, err := os.MkdirTemp("/tmp", "jf-f7-*")
	tMust(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	origRealmAPIDir, origRealmCfgPath := realmAPIDir, realmTunnelExitConfigPath
	t.Cleanup(func() {
		realmAPIDir = origRealmAPIDir
		realmTunnelExitConfigPath = origRealmCfgPath
	})
	realmAPIDir = tmpDir
	realmTunnelExitConfigPath = filepath.Join(tmpDir, "tunnel-exit.toml")
	// Rolled-back on-disk config still has port 30001 as TCP-only (use_udp = false) and lacks failed new port 30002.
	rolledBackToml := `[network]
no_tcp = false
use_udp = true

[[endpoints]]
id = "jf-exit-20001"
listen = "[::]:20001"
remote = "127.0.0.1:9"
use_udp = true

[[endpoints]]
id = "jf-exit-30001"
listen = "[::]:30001"
remote = "198.51.100.10:443"
use_udp = false
`
	tMust(t, os.WriteFile(realmTunnelExitConfigPath, []byte(rolledBackToml), 0600))
	// Desired sync config asked to upgrade 30001 to TCP+UDP and add 30002.
	desiredToml := `[network]
no_tcp = false
use_udp = true

[[endpoints]]
id = "jf-exit-20001"
listen = "[::]:20001"
remote = "127.0.0.1:9"
use_udp = true

[[endpoints]]
id = "jf-exit-30001"
listen = "[::]:30001"
remote = "198.51.100.10:443"
use_udp = true

[[endpoints]]
id = "jf-exit-30002"
listen = "[::]:30002"
remote = "198.51.100.11:443"
use_udp = false
`
	sockPath := realmTunnelExitSocketPath()
	uln, err := net.Listen("unix", sockPath)
	tMust(t, err)
	mux := http.NewServeMux()
	mux.HandleFunc("/endpoints", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(realmEndpointsResp{
			Code: 0,
			Endpoints: []realmEndpointSnapshot{
				{ID: "jf-exit-20001", Remote: "127.0.0.1:9", Listen: "[::]:20001", TCPListening: true, UDPListening: true},
				{ID: "jf-exit-30001", Remote: "198.51.100.10:443", Listen: "[::]:30001", TCPListening: true, UDPListening: false},
			},
		})
	})
	apiSrv := &http.Server{Handler: mux}
	go func() { _ = apiSrv.Serve(uln) }()
	t.Cleanup(func() { _ = apiSrv.Close(); _ = uln.Close() })

	readyAfterRollback := collectSharedRuntimeReadyTunnelPortsForAction(action{
		ForwardType: "realm-tunnel-sync",
		ManagedConfigs: []managedConfigSpec{{
			Path:          realmTunnelExitConfigPath,
			ContentBase64: base64.StdEncoding.EncodeToString([]byte(desiredToml)),
			Format:        "toml",
			ServiceName:   realmTunnelExitServiceName,
		}},
	})
	tAssert(t, slices.Equal(readyAfterRollback, []int{20001}),
		"F7: readyPorts must include only ports matching desired protocols (expected [20001], excluding rolled-back tcp-only 30001 and missing 30002), got %v",
		readyAfterRollback)
}

func TestProtocolSwitchAndFailoverRegressionsAgent(t *testing.T) {
	// 1. Multi-tunnel exit GOST <-> Realm port handoff ordering (unidirectional AND simultaneous bidirectional swap).
	origGostPath, origRealmPath, origRealmAPIDir := tunnelRuntimeConfigPath, realmTunnelExitConfigPath, realmAPIDir
	t.Cleanup(func() {
		tunnelRuntimeConfigPath, realmTunnelExitConfigPath, realmAPIDir = origGostPath, origRealmPath, origRealmAPIDir
	})
	tmpDir, err := os.MkdirTemp("/tmp", "jf-handoff-*")
	tMust(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	tunnelRuntimeConfigPath = filepath.Join(tmpDir, "tunnel-gost.json")
	realmTunnelExitConfigPath = filepath.Join(tmpDir, "tunnel-exit.toml")
	realmAPIDir = tmpDir

	mkGostCfg := func(ports ...int) string {
		svcs := make([]map[string]any, 0, len(ports))
		for _, p := range ports {
			svcs = append(svcs, map[string]any{"name": fmt.Sprintf("jf-tunnel-exit-%d", p), "addr": fmt.Sprintf(":%d", p)})
		}
		raw, _ := json.Marshal(map[string]any{"services": svcs})
		return string(raw)
	}
	mkRealmCfg := func(ports ...int) string {
		var b strings.Builder
		b.WriteString("[network]\nno_tcp = false\nuse_udp = false\n\n")
		for _, p := range ports {
			fmt.Fprintf(&b, "[[endpoints]]\nid = \"jf-exit-%d\"\nlisten = \"[::0]:%d\"\nremote = \"127.0.0.1:9\"\nnetwork = { use_udp = false }\nlisten_transport = \"tls;servername=edge.example.com\"\n\n", p, p)
		}
		return b.String()
	}
	mkSyncJob := func(ft, path, svc, format, body string) actionJob {
		return actionJob{
			action: action{
				Op: "apply", StatusType: "runtime", ForwardType: ft,
				ManagedConfigs: []managedConfigSpec{{Path: path, ServiceName: svc, Format: format, ContentBase64: base64.StdEncoding.EncodeToString([]byte(body))}},
			},
			done:   make(chan struct{}),
			result: newActionJobResult(),
		}
	}

	// Case A: Tunnel 1 stays GOST (:20001), Tunnel 2 switches GOST -> Realm (:20002). Both remain active, yet GOST must run before Realm!
	tMust(t, os.WriteFile(tunnelRuntimeConfigPath, []byte(mkGostCfg(20001, 20002)), 0600))
	tMust(t, os.WriteFile(realmTunnelExitConfigPath, []byte(mkRealmCfg()), 0600))
	jobsA := []actionJob{
		mkSyncJob("gost-runtime-sync", tunnelRuntimeConfigPath, tunnelRuntimeServiceName, "json", mkGostCfg(20001)),
		mkSyncJob("realm-tunnel-sync", realmTunnelExitConfigPath, realmTunnelExitServiceName, "toml", mkRealmCfg(20002)),
	}
	linkSharedRuntimeTransitions(jobsA, map[string]map[string]bool{})
	tAssert(t, slices.Contains(jobsA[1].prerequisites, jobsA[0].done), "Case A: realm-tunnel-sync must wait for gost-runtime-sync to release :20002")
	tAssert(t, len(jobsA[0].prerequisites) == 0, "Case A: gost-runtime-sync must have no circular prerequisite")

	// Case B: Tunnel 1 stays Realm (:20001), Tunnel 2 switches Realm -> GOST (:20002). Realm must run before GOST!
	tMust(t, os.WriteFile(tunnelRuntimeConfigPath, []byte(mkGostCfg()), 0600))
	tMust(t, os.WriteFile(realmTunnelExitConfigPath, []byte(mkRealmCfg(20001, 20002)), 0600))
	jobsB := []actionJob{
		mkSyncJob("gost-runtime-sync", tunnelRuntimeConfigPath, tunnelRuntimeServiceName, "json", mkGostCfg(20002)),
		mkSyncJob("realm-tunnel-sync", realmTunnelExitConfigPath, realmTunnelExitServiceName, "toml", mkRealmCfg(20001)),
	}
	linkSharedRuntimeTransitions(jobsB, map[string]map[string]bool{})
	tAssert(t, slices.Contains(jobsB[0].prerequisites, jobsB[1].done), "Case B: gost-runtime-sync must wait for realm-tunnel-sync to release :20002")

	// Case C: Simultaneous bidirectional swap (:20001 GOST->Realm AND :20002 Realm->GOST) attaches preRun releasing :20002 from Realm Unix API before GOST -> Realm!
	var deletedIDs []string
	uln, err := net.Listen("unix", realmTunnelExitSocketPath())
	tMust(t, err)
	apiSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/endpoints/") {
			deletedIDs = append(deletedIDs, strings.TrimPrefix(r.URL.Path, "/endpoints/"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0}`))
	})}
	go func() { _ = apiSrv.Serve(uln) }()
	t.Cleanup(func() { _ = apiSrv.Close(); _ = uln.Close() })

	tMust(t, os.WriteFile(tunnelRuntimeConfigPath, []byte(mkGostCfg(20001)), 0600))
	tMust(t, os.WriteFile(realmTunnelExitConfigPath, []byte(mkRealmCfg(20002)), 0600))
	jobsC := []actionJob{
		mkSyncJob("gost-runtime-sync", tunnelRuntimeConfigPath, tunnelRuntimeServiceName, "json", mkGostCfg(20002)),
		mkSyncJob("realm-tunnel-sync", realmTunnelExitConfigPath, realmTunnelExitServiceName, "toml", mkRealmCfg(20001)),
	}
	linkSharedRuntimeTransitions(jobsC, map[string]map[string]bool{})
	tAssert(t, jobsC[0].preRun != nil, "Case C: bidirectional swap must install preRun on gost-runtime-sync to release Realm->GOST ports")
	tAssert(t, slices.Contains(jobsC[1].prerequisites, jobsC[0].done), "Case C: realm-tunnel-sync must wait for gost-runtime-sync")
	jobsC[0].preRun()
	tAssert(t, slices.Equal(deletedIDs, []string{"jf-exit-20002"}), "Case C: preRun must DELETE jf-exit-20002 from live Realm API, got %v", deletedIDs)

	// 2. Realm tunnel exit snapshot matching catches stale listen_transport, extra_remotes, balance, and proxy flags.
	desiredTLS := parseRealmTunnelExitDesiredEndpoints(
		"[network]\nno_tcp = false\nuse_udp = false\n\n[[endpoints]]\nid = \"jf-exit-24443\"\nlisten = \"[::0]:24443\"\nremote = \"198.51.100.10:443\"\nnetwork = { use_udp = false, accept_proxy = true, send_proxy = true, send_proxy_version = 2 }\nextra_remotes = [\"198.51.100.11:443\"]\nbalance = \"ha: 1, 1\"\nlisten_transport = \"ws;host=edge.example.com;path=/ws;tls;servername=edge.example.com\"\n",
	)
	tAssert(t, len(desiredTLS) == 1, "expected 1 parsed endpoint")
	tr, fl, v2 := true, false, 2
	staleTransport := []realmEndpointSnapshot{{
		ID: "jf-exit-24443", Listen: "[::]:24443", Remote: "198.51.100.10:443", TCPListening: true, UDPListening: false,
		Config: &realmEndpointConfigSnapshot{
			ListenTransport: "tls;servername=edge.example.com",
			ExtraRemotes:    []string{"198.51.100.11:443"},
			Balance:         "ha: 1, 1",
			Network:         &realmEndpointConfigNetworkSnapshot{AcceptProxy: &tr, SendProxy: &tr, SendProxyVersion: &v2},
		},
	}}
	tAssert(t, len(missingRealmTunnelExitEndpoints(desiredTLS, staleTransport)) == 1, "stale listen_transport (tls vs wss) must NOT match desired endpoint")
	staleProxy := []realmEndpointSnapshot{{
		ID: "jf-exit-24443", Listen: "[::]:24443", Remote: "198.51.100.10:443", TCPListening: true, UDPListening: false,
		Config: &realmEndpointConfigSnapshot{
			ListenTransport: "ws;host=edge.example.com;path=/ws;tls;servername=edge.example.com",
			ExtraRemotes:    []string{"198.51.100.11:443"},
			Balance:         "ha: 1, 1",
			Network:         &realmEndpointConfigNetworkSnapshot{AcceptProxy: &fl, SendProxy: &tr, SendProxyVersion: &v2},
		},
	}}
	tAssert(t, len(missingRealmTunnelExitEndpoints(desiredTLS, staleProxy)) == 1, "stale accept_proxy flag must NOT match desired endpoint")
	exactMatch := []realmEndpointSnapshot{{
		ID: "jf-exit-24443", Listen: "[::]:24443", Remote: "198.51.100.10:443", TCPListening: true, UDPListening: false,
		Config: &realmEndpointConfigSnapshot{
			ListenTransport: "ws;host=edge.example.com;path=/ws;tls;servername=edge.example.com",
			ExtraRemotes:    []string{"198.51.100.11:443"},
			Balance:         "ha: 1, 1",
			Network:         &realmEndpointConfigNetworkSnapshot{AcceptProxy: &tr, SendProxy: &tr, SendProxyVersion: &v2},
		},
	}}
	tAssert(t, len(missingRealmTunnelExitEndpoints(desiredTLS, exactMatch)) == 0, "matching listen_transport, extra_remotes, balance, and proxy flags must pass")

	// 3. Realm API payload fast failover tuning (tcp_timeout=3, max_fails=1, fail_timeout=30000 for ha: failover; tcp_timeout=10 for single remote).
	haPayload := buildRealmAPIEndpointPayload("jf-port-25000-tcp", PortForwardSpec{
		Tool: "realm", Protocol: "tcp", ListenPort: 25000, TargetHost: "198.51.100.1", TargetPort: 443,
		ExtraRemotes: []string{"198.51.100.2:443"}, Balance: "ha: 1, 1",
	})
	haNet := haPayload["network"].(map[string]any)
	tAssert(t, haNet["tcp_timeout"] == 3 && haNet["max_fails"] == 1 && haNet["fail_timeout"] == 30000, "HA Realm endpoint must use fast failover timeouts, got %+v", haNet)
	singlePayload := buildRealmAPIEndpointPayload("jf-port-25001-tcp", PortForwardSpec{
		Tool: "realm", Protocol: "tcp", ListenPort: 25001, TargetHost: "198.51.100.1", TargetPort: 443,
	})
	singleNet := singlePayload["network"].(map[string]any)
	tAssert(t, singleNet["tcp_timeout"] == 10, "single-target Realm endpoint must retain tcp_timeout=10, got %+v", singleNet)
}
