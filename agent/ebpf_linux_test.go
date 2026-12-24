//go:build linux

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func sleep50ms() { time.Sleep(50 * time.Millisecond) }
func fmtStatsLine(inBytes, outBytes uint64) string {
	return fmt.Sprintf("in=%d out=%d\n", inBytes, outBytes)
}

func TestLinuxKernelJustForwardEBPFLiveLoadAndMultiBackend(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_BPF/CAP_NET_ADMIN for live kernel eBPF verification")
	}
	capRes := probeJustForwardCapability()
	if !capRes.Supported {
		t.Skipf("host kernel/environment unsupported for live eBPF test: %s", capRes.Reason)
	}

	pinDir := filepath.Join("/sys/fs/bpf", "justforward_test_live")
	t.Setenv("JUSTFORWARD_BPF_PIN_PATH", pinDir)
	defer func() {
		stopJustForwardEBPFManager(false)
		_ = removeBPFPinnedMaps(pinDir)
	}()

	// 1. Apply a 3-backend round_robin JustForward rule (unlimited -> jf_rate_map entry MUST NOT exist).
	spec := PortForwardSpec{
		RuleID:             9001,
		Tool:               "justforward",
		Protocol:           "both",
		ListenPort:         29001,
		TargetHost:         "10.200.0.10",
		TargetPort:         443,
		ExtraRemotes:       []string{"10.200.0.11:443", "10.200.0.12:443"},
		Balance:            "round_robin",
		JustForwardTCPMode: "tc_l4",
		RateLimitMbps:      0,
	}
	if err := applyJustForwardForward(spec); err != nil {
		t.Fatalf("applyJustForwardForward(unlimited 3-backend) failed: %v", err)
	}

	jfEBPFManager.mu.Lock()
	active := jfEBPFManager.rules[9001]
	if active == nil {
		jfEBPFManager.mu.Unlock()
		t.Fatal("expected active rule 9001")
	}
	gen1 := active.generation
	if active.backendCount != 3 {
		jfEBPFManager.mu.Unlock()
		t.Fatalf("expected 3 backends, got %d", active.backendCount)
	}
	// Verify jf_rate_map has NO entry for unlimited rule (zero spinlock contention).
	var rateState jfBPFRateState
	rid := uint32(9001)
	if err := jfEBPFManager.coll.Maps["jf_rate_map"].Lookup(&rid, &rateState); err == nil {
		jfEBPFManager.mu.Unlock()
		t.Fatalf("expected no jf_rate_map entry for unlimited rule, got %+v", rateState)
	}
	// Verify jf_rules_map stores LBStrategy == round_robin.
	var ruleVal jfBPFRuleVal
	keyTCP := jfBPFRuleKey{Proto: jfBPFProtoTCP, Family: jfBPFAfInet, ListenPort: htonsU16(29001)}
	if err := jfEBPFManager.coll.Maps["jf_rules_map"].Lookup(&keyTCP, &ruleVal); err != nil {
		jfEBPFManager.mu.Unlock()
		t.Fatalf("jf_rules_map TCP lookup failed: %v", err)
	}
	if ruleVal.LBStrategy != jfBPFLBRoundRobin || ruleVal.BackendCount != 3 {
		jfEBPFManager.mu.Unlock()
		t.Fatalf("unexpected jf_rule_val: %+v", ruleVal)
	}
	if (ruleVal.Flags & jfBPFRuleFlagRateLimited) != 0 {
		jfEBPFManager.mu.Unlock()
		t.Fatalf("expected unlimited rule to NOT have JF_RULE_FLAG_RATE_LIMITED, flags=0x%x", ruleVal.Flags)
	}
	// Verify jf_active_ports_map has bit set for listen port 29001.
	portWordIdx := uint32(29001 >> 6)
	var portWord uint64
	if err := jfEBPFManager.coll.Maps["jf_active_ports_map"].Lookup(&portWordIdx, &portWord); err != nil {
		jfEBPFManager.mu.Unlock()
		t.Fatalf("jf_active_ports_map lookup failed: %v", err)
	}
	if (portWord & (1 << (29001 & 63))) == 0 {
		jfEBPFManager.mu.Unlock()
		t.Fatalf("expected active listen port 29001 bit set in jf_active_ports_map")
	}
	// Verify XDP UDP fast path program loaded cleanly through the kernel BPF verifier.
	if jfEBPFManager.coll.Programs["jf_xdp_udp_ingress"] == nil {
		jfEBPFManager.mu.Unlock()
		t.Fatal("expected jf_xdp_udp_ingress program loaded in kernel")
	}
	epoch1 := jfEBPFManager.statsEpoch
	jfEBPFManager.mu.Unlock()

	// 2. Idempotent re-apply MUST NOT bump generation (zero mid-stream NAT invalidation / zero drops).
	if err := applyJustForwardForward(spec); err != nil {
		t.Fatalf("idempotent re-apply failed: %v", err)
	}
	jfEBPFManager.mu.Lock()
	gen2 := jfEBPFManager.rules[9001].generation
	jfEBPFManager.mu.Unlock()
	if gen2 != gen1 {
		t.Fatalf("idempotent re-apply bumped generation %d -> %d (would drop active NAT flows!)", gen1, gen2)
	}

	// 3. Apply symmetric rate limit (200 Mbps) -> verify independent bidirectional BpsOut & BpsIn.
	specLimited := spec
	specLimited.RateLimitMbps = 200
	if err := applyJustForwardForward(specLimited); err != nil {
		t.Fatalf("applyJustForwardForward(200Mbps) failed: %v", err)
	}
	jfEBPFManager.mu.Lock()
	if err := jfEBPFManager.coll.Maps["jf_rate_map"].Lookup(&rid, &rateState); err != nil {
		jfEBPFManager.mu.Unlock()
		t.Fatalf("expected jf_rate_map entry for 200Mbps rule: %v", err)
	}
	if err := jfEBPFManager.coll.Maps["jf_rules_map"].Lookup(&keyTCP, &ruleVal); err != nil {
		jfEBPFManager.mu.Unlock()
		t.Fatalf("jf_rules_map lookup after 200Mbps failed: %v", err)
	}
	jfEBPFManager.mu.Unlock()
	if (ruleVal.Flags & jfBPFRuleFlagRateLimited) == 0 {
		t.Fatalf("expected 200Mbps rule to set JF_RULE_FLAG_RATE_LIMITED, flags=0x%x", ruleVal.Flags)
	}
	if rateState.BpsOut != 25_000_000 || rateState.BpsIn != 25_000_000 {
		t.Fatalf("expected symmetric bidirectional 25MB/s each direction, got out=%d in=%d", rateState.BpsOut, rateState.BpsIn)
	}

	// 4. Verify sockmap paths are pinned & accessible and exec-upgrade preserves pins + statsEpoch.
	shPath, smPath, ready := justforwardSockmapPaths()
	if !ready || shPath == "" || smPath == "" {
		t.Fatalf("expected ready sockmap paths, got ready=%v sh=%q sm=%q", ready, shPath, smPath)
	}
	if _, err := os.Stat(shPath); err != nil {
		t.Fatalf("sockhash pin missing: %v", err)
	}
	stopJustForwardEBPFManager(true)
	jfEBPFManager.mu.Lock()
	jfEBPFManager.stopping.Store(false)
	jfEBPFManager.mu.Unlock()
	if err := applyJustForwardForward(specLimited); err != nil {
		t.Fatalf("reload after exec-upgrade preserve failed: %v", err)
	}
	jfEBPFManager.mu.Lock()
	epoch2 := jfEBPFManager.statsEpoch
	// Verify sockmap map re-opened cleanly from pin.
	if jfEBPFManager.coll.Maps["jf_sockhash_map"].Type() != ebpf.SockHash {
		jfEBPFManager.mu.Unlock()
		t.Fatal("expected SockHash map after reload")
	}
	jfEBPFManager.mu.Unlock()
	if epoch1 == "" || epoch1 != epoch2 {
		t.Fatalf("statsEpoch did not persist across exec upgrade: %q -> %q", epoch1, epoch2)
	}

	// 5. Verify live traffic snapshot & clean removal.
	snaps := justforwardNativeTrafficSnapshot([]localRuleState{{RuleID: 9001, Port: "29001", ForwardType: "justforward"}})
	if _, ok := snaps["29001"]; !ok {
		t.Fatalf("expected traffic snapshot for rule 9001, got %+v", snaps)
	}
	removeJustForwardForwardForPort(9001, 29001, "both")
	jfEBPFManager.mu.Lock()
	_ = jfEBPFManager.coll.Maps["jf_active_ports_map"].Lookup(&portWordIdx, &portWord)
	jfEBPFManager.mu.Unlock()
	if (portWord & (1 << (29001 & 63))) != 0 {
		t.Fatalf("expected active listen port 29001 bit cleared in jf_active_ports_map after removal")
	}

	// Verify active TCP health probe flips dead backend down after 2 failures without crashing.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("dead listen: %v", err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()
	liveHost, livePortStr, _ := net.SplitHostPort(ln.Addr().String())
	var livePort int
	for _, ch := range livePortStr {
		livePort = livePort*10 + int(ch-'0')
	}
	specHealth := PortForwardSpec{
		RuleID:             9002,
		Tool:               "justforward",
		Protocol:           "tcp",
		ListenPort:         29002,
		TargetHost:         liveHost,
		TargetPort:         livePort,
		ExtraRemotes:       []string{deadAddr},
		Balance:            "round_robin",
		JustForwardTCPMode: "tc_l4",
	}
	if err := applyJustForwardForward(specHealth); err != nil {
		t.Fatalf("apply health rule: %v", err)
	}
	jfEBPFManager.probeMultiBackendHealth()
	jfEBPFManager.probeMultiBackendHealth()
	jfEBPFManager.mu.Lock()
	h0 := jfEBPFManager.rules[9002].backends[0].Healthy
	h1 := jfEBPFManager.rules[9002].backends[1].Healthy
	jfEBPFManager.mu.Unlock()
	if h0 != 1 || h1 != 0 {
		t.Fatalf("expected live backend healthy=1 and dead backend healthy=0 after 2 probes, got h0=%d h1=%d", h0, h1)
	}
	removeJustForwardForwardForPort(9002, 29002, "tcp")

	// 6. Regression: preparing a companion justforward_sockmap TCP guard MUST NOT delete
	//    the rule's eBPF UDP forwarding entry, active port bitmap, or EDT rate-limit map!
	specSockmap := PortForwardSpec{
		RuleID:             9003,
		Tool:               "justforward",
		Protocol:           "both",
		ListenPort:         29003,
		TargetHost:         "198.51.100.30",
		TargetPort:         8388,
		JustForwardTCPMode: "sockmap",
		RateLimitMbps:      100,
	}
	if err := applyJustForwardForward(specSockmap); err != nil {
		t.Fatalf("apply sockmap+udp rule 9003 failed: %v", err)
	}
	prepareProtocolGuardPort(guardRule{
		RuleID: 9003, ListenPort: 29003, TargetIP: "198.51.100.30", TargetPort: 8388,
		BackendPort: 0, BackendForwardType: "justforward", Protocol: "tcp",
		EngineMode: "justforward_sockmap", Policy: protocolPolicy{BlockHTTP: true},
	})
	jfEBPFManager.mu.Lock()
	r9003 := jfEBPFManager.rules[9003]
	udpKey := jfBPFRuleKey{Proto: jfBPFProtoUDP, Family: jfBPFAfInet, ListenPort: htonsU16(29003)}
	var udpVal jfBPFRuleVal
	udpErr := jfEBPFManager.coll.Maps["jf_rules_map"].Lookup(&udpKey, &udpVal)
	var rateVal9003 jfBPFRateState
	rid9003 := uint32(9003)
	rateErr := jfEBPFManager.coll.Maps["jf_rate_map"].Lookup(&rid9003, &rateVal9003)
	jfEBPFManager.mu.Unlock()
	if r9003 == nil || udpErr != nil || udpVal.RuleID != 9003 {
		t.Fatalf("prepareProtocolGuardPort wiped companion eBPF UDP rule 9003! active=%v udpErr=%v val=%+v", r9003, udpErr, udpVal)
	}
	if rateErr != nil || rateVal9003.BpsOut == 0 {
		t.Fatalf("prepareProtocolGuardPort wiped companion EDT rate map for rule 9003! err=%v val=%+v", rateErr, rateVal9003)
	}
	// Proto-scoped removal of TCP only must also preserve the UDP key; full "both" removal clears it.
	removeJustForwardForwardForPort(9003, 29003, "tcp")
	jfEBPFManager.mu.Lock()
	udpErrAfterTcpRm := jfEBPFManager.coll.Maps["jf_rules_map"].Lookup(&udpKey, &udpVal)
	jfEBPFManager.mu.Unlock()
	if udpErrAfterTcpRm != nil {
		t.Fatalf("removeJustForwardForwardForPort(tcp) must preserve UDP rule 9003: %v", udpErrAfterTcpRm)
	}
	removeJustForwardForwardForPort(9003, 29003, "both")
}

func testInternetChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func testUDPv4Checksum(src, dst [4]byte, udp []byte) uint16 {
	var pseudo []byte
	pseudo = append(pseudo, src[:]...)
	pseudo = append(pseudo, dst[:]...)
	pseudo = append(pseudo, 0, 17, byte(len(udp)>>8), byte(len(udp)))
	buf := make([]byte, len(pseudo)+len(udp))
	copy(buf, pseudo)
	copy(buf[len(pseudo):], udp)
	buf[len(pseudo)+6] = 0
	buf[len(pseudo)+7] = 0
	c := testInternetChecksum(buf)
	if c == 0 {
		return 0xFFFF
	}
	return c
}

func testUDPv6Checksum(src, dst [16]byte, udp []byte) uint16 {
	var pseudo [40]byte
	copy(pseudo[0:16], src[:])
	copy(pseudo[16:32], dst[:])
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(udp)))
	pseudo[39] = 17
	buf := make([]byte, len(pseudo)+len(udp))
	copy(buf, pseudo[:])
	copy(buf[len(pseudo):], udp)
	buf[len(pseudo)+6] = 0
	buf[len(pseudo)+7] = 0
	c := testInternetChecksum(buf)
	if c == 0 {
		return 0xFFFF
	}
	return c
}

func testEBPFMonotonicNowNs() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return uint64(ts.Sec)*1_000_000_000 + uint64(ts.Nsec)
}

func packMacsToU32(dmac, smac [6]byte) [3]uint32 {
	var raw [12]byte
	copy(raw[0:6], dmac[:])
	copy(raw[6:12], smac[:])
	return [3]uint32{
		binary.LittleEndian.Uint32(raw[0:4]),
		binary.LittleEndian.Uint32(raw[4:8]),
		binary.LittleEndian.Uint32(raw[8:12]),
	}
}

func TestLinuxKernelJustForwardXDPUdpFastPathAndTCNonMutation(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_BPF/CAP_NET_ADMIN for live kernel BPF_PROG_TEST_RUN verification")
	}
	capRes := probeJustForwardCapability()
	if !capRes.Supported {
		t.Skipf("host kernel/environment unsupported: %s", capRes.Reason)
	}

	pinDir := filepath.Join("/sys/fs/bpf", "justforward_test_xdp_run")
	t.Setenv("JUSTFORWARD_BPF_PIN_PATH", pinDir)
	defer func() {
		stopJustForwardEBPFManager(false)
		_ = removeBPFPinnedMaps(pinDir)
	}()

	// Load BPF collection via a dummy rule so maps & verifier-checked programs are live in kernel.
	spec := PortForwardSpec{
		RuleID:             9200,
		Tool:               "justforward",
		Protocol:           "udp",
		ListenPort:         29200,
		TargetHost:         "10.200.9.20",
		TargetPort:         5300,
		JustForwardTCPMode: "tc_l4",
		RateLimitMbps:      0,
	}
	if err := applyJustForwardForward(spec); err != nil {
		t.Fatalf("applyJustForwardForward failed: %v", err)
	}

	jfEBPFManager.mu.Lock()
	xdpProg := jfEBPFManager.coll.Programs["jf_xdp_udp_ingress"]
	tcIngress := jfEBPFManager.coll.Programs["jf_tc_ingress"]
	tcEgress := jfEBPFManager.coll.Programs["jf_tc_egress"]
	fwdMap := jfEBPFManager.coll.Maps["jf_nat_fwd_map"]
	revMap := jfEBPFManager.coll.Maps["jf_nat_rev_map"]
	jfEBPFManager.mu.Unlock()

	type testXDPMd struct {
		Data           uint32
		DataEnd        uint32
		DataMeta       uint32
		IngressIfindex uint32
		RxQueueIndex   uint32
		EgressIfindex  uint32
	}

	nowNs := testEBPFMonotonicNowNs()
	wantDmac := [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01}
	wantSmac := [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x02}

	// 1. XDP IPv4 UDP FullNAT fast path -> XDP_TX (3) with exact RFC 1624 L3+L4 checksums!
	clientV4 := netip.MustParseAddr("198.51.100.10")
	origDstV4 := netip.MustParseAddr("203.0.113.1")
	snatV4 := netip.MustParseAddr("10.200.9.1")
	backendV4 := netip.MustParseAddr("10.200.9.20")
	clientIP, _, _ := addrToJFIP(clientV4)
	origDstIP, _, _ := addrToJFIP(origDstV4)
	snatIP, _, _ := addrToJFIP(snatV4)
	backendIP, _, _ := addrToJFIP(backendV4)

	fwdKey := jfBPFNatFwdKey{
		Proto:   jfBPFProtoUDP,
		Family:  jfBPFAfInet,
		SrcPort: htonsU16(41234),
		DstPort: htonsU16(29200),
		SrcIP:   clientIP,
		DstIP:   origDstIP,
	}
	fwdVal := jfBPFNatFwdVal{
		RuleID:        9200,
		Generation:    1,
		FibOutIfindex: 1, // loopback ifindex == ctx.IngressIfindex -> triggers XDP_TX!
		BackendPort:   htonsU16(5300),
		SnatPort:      htonsU16(56123),
		RateLimited:   0,
		FibValid:      1,
		LastSeenNs:    nowNs,
		FibTsNs:       nowNs,
		RevTouchNs:    nowNs,
		BackendIP:     backendIP,
		SnatIP:        snatIP,
		FibMacs:       packMacsToU32(wantDmac, wantSmac),
	}
	if err := fwdMap.Update(&fwdKey, &fwdVal, ebpf.UpdateAny); err != nil {
		t.Fatalf("seed jf_nat_fwd_map: %v", err)
	}

	buildUDPv4Pkt := func(src, dst [4]byte, sport, dport uint16, payload []byte) []byte {
		udpLen := 8 + len(payload)
		totLen := 20 + udpLen
		pkt := make([]byte, 14+totLen)
		copy(pkt[0:6], []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01})
		copy(pkt[6:12], []byte{0xca, 0xfe, 0xba, 0xbe, 0x00, 0x02})
		binary.BigEndian.PutUint16(pkt[12:14], 0x0800)
		ip := pkt[14:34]
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:4], uint16(totLen))
		ip[8] = 64
		ip[9] = 17
		copy(ip[12:16], src[:])
		copy(ip[16:20], dst[:])
		binary.BigEndian.PutUint16(ip[10:12], testInternetChecksum(ip))
		udp := pkt[34:]
		binary.BigEndian.PutUint16(udp[0:2], sport)
		binary.BigEndian.PutUint16(udp[2:4], dport)
		binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
		copy(udp[8:], payload)
		binary.BigEndian.PutUint16(udp[6:8], testUDPv4Checksum(src, dst, udp))
		return pkt
	}

	payload := []byte("justforward-xdp-udp-v4-checksum-verify!")
	pktV4 := buildUDPv4Pkt(clientV4.As4(), origDstV4.As4(), 41234, 29200, payload)
	outV4 := make([]byte, len(pktV4)+64)
	ctxIn := testXDPMd{DataEnd: uint32(len(pktV4)), IngressIfindex: 1}
	var ctxOut testXDPMd
	ret, err := xdpProg.Run(&ebpf.RunOptions{
		Data:       pktV4,
		DataOut:    outV4,
		Context:    &ctxIn,
		ContextOut: &ctxOut,
	})
	if err != nil {
		t.Fatalf("xdpProg.Run(IPv4 UDP) failed: %v", err)
	}
	if ret != 3 { // XDP_TX == 3
		t.Fatalf("expected XDP_TX (3) for established unlimited UDPv4, got %d (ctxOut=%+v)", ret, ctxOut)
	}
	gotV4 := outV4[:len(pktV4)]
	if !bytes.Equal(gotV4[0:6], wantDmac[:]) || !bytes.Equal(gotV4[6:12], wantSmac[:]) {
		t.Fatalf("XDP MAC rewrite mismatch: got dst=%x src=%x", gotV4[0:6], gotV4[6:12])
	}
	if !bytes.Equal(gotV4[26:30], snatV4.AsSlice()) || !bytes.Equal(gotV4[30:34], backendV4.AsSlice()) {
		t.Fatalf("XDP IPv4 rewrite mismatch: got src=%v dst=%v", net.IP(gotV4[26:30]), net.IP(gotV4[30:34]))
	}
	if binary.BigEndian.Uint16(gotV4[34:36]) != 56123 || binary.BigEndian.Uint16(gotV4[36:38]) != 5300 {
		t.Fatalf("XDP UDPv4 port rewrite mismatch: sport=%d dport=%d",
			binary.BigEndian.Uint16(gotV4[34:36]), binary.BigEndian.Uint16(gotV4[36:38]))
	}
	if c := testInternetChecksum(gotV4[14:34]); c != 0 {
		t.Fatalf("XDP rewritten IPv4 header checksum invalid: residual=0x%04x", c)
	}
	wantUDPCsum := testUDPv4Checksum(snatV4.As4(), backendV4.As4(), gotV4[34:])
	gotUDPCsum := binary.BigEndian.Uint16(gotV4[40:42])
	if gotUDPCsum != wantUDPCsum {
		t.Fatalf("XDP rewritten UDPv4 checksum mismatch: got=0x%04x want=0x%04x", gotUDPCsum, wantUDPCsum)
	}

	// 2. Rate-limited UDP must bypass XDP via XDP_PASS (2) with ZERO packet mutation (so TC EDT paces it!).
	fwdVal.RateLimited = 1
	if err := fwdMap.Update(&fwdKey, &fwdVal, ebpf.UpdateAny); err != nil {
		t.Fatalf("update rate_limited: %v", err)
	}
	outRL := make([]byte, len(pktV4)+64)
	ret, err = xdpProg.Run(&ebpf.RunOptions{
		Data:    pktV4,
		DataOut: outRL,
		Context: &ctxIn,
	})
	if err != nil {
		t.Fatalf("xdpProg.Run(rate-limited UDP) failed: %v", err)
	}
	if ret != 2 { // XDP_PASS == 2
		t.Fatalf("expected XDP_PASS (2) for rate-limited UDP, got %d", ret)
	}
	if !bytes.Equal(outRL[:len(pktV4)], pktV4) {
		t.Fatal("rate-limited UDP packet was mutated before XDP_PASS!")
	}

	// 2b. Cross-NIC XDP redirect via jf_tx_devmap: missing target ifindex MUST XDP_PASS without mutation;
	// present target ifindex in jf_tx_devmap MUST return XDP_REDIRECT (4).
	devMap := jfEBPFManager.coll.Maps["jf_tx_devmap"]
	if devMap == nil {
		t.Fatal("missing jf_tx_devmap")
	}
	fwdVal.RateLimited = 0
	fwdVal.FibOutIfindex = 9999 // not in jf_tx_devmap
	if err := fwdMap.Update(&fwdKey, &fwdVal, ebpf.UpdateAny); err != nil {
		t.Fatalf("update cross-nic missing devmap: %v", err)
	}
	outNoDev := make([]byte, len(pktV4)+64)
	ret, err = xdpProg.Run(&ebpf.RunOptions{
		Data:    pktV4,
		DataOut: outNoDev,
		Context: &ctxIn,
	})
	if err != nil {
		t.Fatalf("xdpProg.Run(missing devmap) failed: %v", err)
	}
	if ret != 2 { // XDP_PASS == 2
		t.Fatalf("expected XDP_PASS (2) when egress ifindex not in jf_tx_devmap, got %d", ret)
	}
	if !bytes.Equal(outNoDev[:len(pktV4)], pktV4) {
		t.Fatal("packet was mutated when egress ifindex was missing from jf_tx_devmap!")
	}

	// Find a real second interface (e.g. eth0) to verify real XDP_REDIRECT (4) via jf_tx_devmap.
	if ifaces, ifErr := net.Interfaces(); ifErr == nil {
		for _, ifc := range ifaces {
			if ifc.Index > 1 {
				targetIdx := uint32(ifc.Index)
				if err := devMap.Update(&targetIdx, &targetIdx, ebpf.UpdateAny); err == nil {
					fwdVal.FibOutIfindex = targetIdx
					_ = fwdMap.Update(&fwdKey, &fwdVal, ebpf.UpdateAny)
					outRedir := make([]byte, len(pktV4)+64)
					ret, err = xdpProg.Run(&ebpf.RunOptions{
						Data:    pktV4,
						DataOut: outRedir,
						Context: &ctxIn,
					})
					_ = devMap.Delete(&targetIdx)
					if err != nil {
						t.Fatalf("xdpProg.Run(XDP_REDIRECT) failed: %v", err)
					}
					if ret != 4 { // XDP_REDIRECT == 4
						t.Fatalf("expected XDP_REDIRECT (4) for cross-NIC jf_tx_devmap hit, got %d", ret)
					}
					break
				}
			}
		}
	}

	// 3. XDP IPv6 reverse UDP FullNAT fast path -> XDP_TX (3) with exact UDPv6 checksum!
	clientV6 := netip.MustParseAddr("2001:db8:1::10")
	origDstV6 := netip.MustParseAddr("2001:db8:2::1")
	snatV6 := netip.MustParseAddr("fd00:10::1")
	backendV6 := netip.MustParseAddr("fd00:10::20")
	c6, _, _ := addrToJFIP(clientV6)
	od6, _, _ := addrToJFIP(origDstV6)
	s6, _, _ := addrToJFIP(snatV6)
	b6, _, _ := addrToJFIP(backendV6)

	revKey6 := jfBPFNatRevKey{
		Proto:       jfBPFProtoUDP,
		Family:      jfBPFAfInet6,
		BackendPort: htonsU16(5300),
		SnatPort:    htonsU16(56123),
		BackendIP:   b6,
		SnatIP:      s6,
	}
	revVal6 := jfBPFNatRevVal{
		RuleID:         9200,
		IngressIfindex: 1,
		FibOutIfindex:  1,
		ClientPort:     htonsU16(41234),
		OrigDstPort:    htonsU16(29200),
		RateLimited:    0,
		FibValid:       1,
		LastSeenNs:     nowNs,
		FibTsNs:        nowNs,
		ClientIP:       c6,
		OrigDstIP:      od6,
		FibMacs:        packMacsToU32(wantDmac, wantSmac),
	}
	if err := revMap.Update(&revKey6, &revVal6, ebpf.UpdateAny); err != nil {
		t.Fatalf("seed jf_nat_rev_map IPv6: %v", err)
	}

	payload6 := []byte("justforward-xdp-udp-v6-reverse-fast-path!")
	udpLen6 := 8 + len(payload6)
	pktV6 := make([]byte, 14+40+udpLen6)
	binary.BigEndian.PutUint16(pktV6[12:14], 0x86DD)
	pktV6[14] = 0x60
	binary.BigEndian.PutUint16(pktV6[18:20], uint16(udpLen6))
	pktV6[20] = 17 // IPPROTO_UDP
	pktV6[21] = 64
	copy(pktV6[22:38], backendV6.AsSlice())
	copy(pktV6[38:54], snatV6.AsSlice())
	udp6 := pktV6[54:]
	binary.BigEndian.PutUint16(udp6[0:2], 5300)
	binary.BigEndian.PutUint16(udp6[2:4], 56123)
	binary.BigEndian.PutUint16(udp6[4:6], uint16(udpLen6))
	copy(udp6[8:], payload6)
	binary.BigEndian.PutUint16(udp6[6:8], testUDPv6Checksum(backendV6.As16(), snatV6.As16(), udp6))

	outV6 := make([]byte, len(pktV6)+64)
	ctxIn6 := testXDPMd{DataEnd: uint32(len(pktV6)), IngressIfindex: 1}
	ret, err = xdpProg.Run(&ebpf.RunOptions{
		Data:    pktV6,
		DataOut: outV6,
		Context: &ctxIn6,
	})
	if err != nil {
		t.Fatalf("xdpProg.Run(IPv6 reverse UDP) failed: %v", err)
	}
	if ret != 3 { // XDP_TX == 3
		t.Fatalf("expected XDP_TX (3) for established reverse UDPv6, got %d", ret)
	}
	gotV6 := outV6[:len(pktV6)]
	if !bytes.Equal(gotV6[22:38], origDstV6.AsSlice()) || !bytes.Equal(gotV6[38:54], clientV6.AsSlice()) {
		t.Fatalf("XDP IPv6 rewrite mismatch: src=%v dst=%v", net.IP(gotV6[22:38]), net.IP(gotV6[38:54]))
	}
	if binary.BigEndian.Uint16(gotV6[54:56]) != 29200 || binary.BigEndian.Uint16(gotV6[56:58]) != 41234 {
		t.Fatalf("XDP UDPv6 port rewrite mismatch")
	}
	wantV6Csum := testUDPv6Checksum(origDstV6.As16(), clientV6.As16(), gotV6[54:])
	gotV6Csum := binary.BigEndian.Uint16(gotV6[60:62])
	if gotV6Csum != wantV6Csum {
		t.Fatalf("XDP rewritten UDPv6 checksum mismatch: got=0x%04x want=0x%04x", gotV6Csum, wantV6Csum)
	}

	// 4. P0-1 TC Ingress non-mutation test: when FIB lookup fails (e.g. unroutable/loopback ingress),
	// jf_tc_ingress MUST return TC_ACT_OK (0) WITHOUT rewriting saddr/daddr (prevents Martian packet drops!).
	fwdVal.FibValid = 0
	fwdVal.RateLimited = 0
	unroutableIP, _, _ := addrToJFIP(netip.MustParseAddr("240.0.0.99"))
	fwdVal.BackendIP = unroutableIP
	if err := fwdMap.Update(&fwdKey, &fwdVal, ebpf.UpdateAny); err != nil {
		t.Fatalf("update unroutable fwd entry: %v", err)
	}
	outTC := make([]byte, len(pktV4)+64)
	ret, err = tcIngress.Run(&ebpf.RunOptions{
		Data:    pktV4,
		DataOut: outTC,
	})
	if err != nil {
		t.Fatalf("tcIngress.Run(unroutable FIB) failed: %v", err)
	}
	if ret != 0 { // TC_ACT_OK == 0
		t.Fatalf("expected TC_ACT_OK (0) on non-redirectable FIB failure, got %d", ret)
	}
	if !bytes.Equal(outTC[:len(pktV4)], pktV4) {
		t.Fatal("P0-1 regression: jf_tc_ingress modified packet headers before FIB failure fallback!")
	}

	// 5. TC Egress 2-instruction fast bypass when mark is unset (unlimited rule).
	ret, err = tcEgress.Run(&ebpf.RunOptions{
		Data: pktV4,
	})
	if err != nil {
		t.Fatalf("tcEgress.Run failed: %v", err)
	}
	if ret != 0 {
		t.Fatalf("expected TC_ACT_OK (0) for unmarked packet in jf_tc_egress, got %d", ret)
	}
}

func runInIsolatedNetNS(ready chan<- int, fn func() error, errCh chan<- error) {
	go func() {
		runtime.LockOSThread()
		// Intentionally do not unlock OS thread so the Go runtime terminates it cleanly on exit.
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			ready <- -1
			errCh <- fmt.Errorf("unshare CLONE_NEWNET: %w", err)
			return
		}
		nsPath := fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid())
		f, err := os.Open(nsPath)
		if err != nil {
			ready <- -1
			errCh <- fmt.Errorf("open netns %s: %w", nsPath, err)
			return
		}
		defer f.Close()
		ready <- int(f.Fd())
		errCh <- fn()
	}()
}

// TestLinuxKernelJustForwardTCFullNATLivePacketPlane spins up 3 isolated Linux network namespaces
// (client <-> dual-NIC front <-> backend) and pumps real UDP + 512KB GRO/GSO TCP tc_l4 traffic
// through live kernel TC-BPF, verifying zero byte loss, coalesced CHECKSUM_PARTIAL rewrites,
// bidirectional FIB+MAC cache hits, and PERCPU_HASH traffic accounting.
func TestLinuxKernelJustForwardTCFullNATLivePacketPlane(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_BPF/CAP_NET_ADMIN for live netns packet-plane verification")
	}
	capRes := probeJustForwardCapability()
	if !capRes.Supported {
		t.Skipf("host kernel/environment unsupported: %s", capRes.Reason)
	}

	clientNSReady := make(chan int, 1)
	clientStart := make(chan int, 1)
	clientErrCh := make(chan error, 1)

	backendNSReady := make(chan int, 1)
	backendStart := make(chan struct{})
	backendReady := make(chan struct{})
	backendStop := make(chan struct{})
	backendErrCh := make(chan error, 1)

	frontNSReady := make(chan int, 1)
	frontDone := make(chan error, 1)

	runInIsolatedNetNS(clientNSReady, func() error {
		myNsFd := <-clientStart
		lo, err := netlink.LinkByName("lo")
		if err == nil {
			_ = netlink.LinkSetUp(lo)
		}
		eth, err := netlink.LinkByName("c_eth0")
		if err != nil {
			return fmt.Errorf("client LinkByName(c_eth0): %w", err)
		}
		addr, _ := netlink.ParseAddr("10.211.0.2/24")
		if err := netlink.AddrAdd(eth, addr); err != nil {
			return fmt.Errorf("client AddrAdd: %w", err)
		}
		addr6, _ := netlink.ParseAddr("fd00:211::2/64")
		addr6.Flags = unix.IFA_F_NODAD
		_ = netlink.AddrAdd(eth, addr6)
		if err := netlink.LinkSetUp(eth); err != nil {
			return fmt.Errorf("client LinkSetUp: %w", err)
		}
		if err := netlink.RouteAdd(&netlink.Route{
			LinkIndex: eth.Attrs().Index,
			Gw:        net.ParseIP("10.211.0.1"),
		}); err != nil {
			return fmt.Errorf("client default route: %w", err)
		}
		_ = netlink.RouteAdd(&netlink.Route{
			LinkIndex: eth.Attrs().Index,
			Gw:        net.ParseIP("fd00:211::1"),
		})

		// 1. Pump 50 UDP packets over live TC-BPF FullNAT (verifies first-pkt FIB cache + 49 cached hits).
		uconn, err := net.DialTimeout("udp4", "10.211.0.1:29300", 2*time.Second)
		if err != nil {
			return fmt.Errorf("UDP dial: %w", err)
		}
		defer uconn.Close()
		buf := make([]byte, 2048)
		for i := 0; i < 50; i++ {
			msg := fmt.Sprintf("jf-live-udp-%03d-payload", i)
			_ = uconn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := uconn.Write([]byte(msg)); err != nil {
				return fmt.Errorf("UDP write %d: %w", i, err)
			}
			n, err := uconn.Read(buf)
			if err != nil {
				return fmt.Errorf("UDP read %d: %w", i, err)
			}
			if string(buf[:n]) != msg {
				return fmt.Errorf("UDP echo mismatch at %d: got %q want %q", i, string(buf[:n]), msg)
			}
		}

		// 2. Pump 4 concurrent 128KB TCP tc_l4 streams (512KB total -> real kernel GSO/GRO + CHECKSUM_PARTIAL!).
		payload128K := make([]byte, 128*1024)
		for i := range payload128K {
			payload128K[i] = byte((i*31 + 7) & 0xFF)
		}
		var wg sync.WaitGroup
		var mu sync.Mutex
		var firstStreamErr error
		for sIdx := 0; sIdx < 4; sIdx++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				runtime.LockOSThread()
				if err := unix.Setns(myNsFd, unix.CLONE_NEWNET); err != nil {
					mu.Lock()
					if firstStreamErr == nil {
						firstStreamErr = fmt.Errorf("TCP stream %d setns: %w", idx, err)
					}
					mu.Unlock()
					return
				}
				conn, err := net.DialTimeout("tcp4", "10.211.0.1:29300", 3*time.Second)
				if err != nil {
					mu.Lock()
					if firstStreamErr == nil {
						firstStreamErr = fmt.Errorf("TCP stream %d dial: %w", idx, err)
					}
					mu.Unlock()
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
				tc := conn.(*net.TCPConn)
				writeErrCh := make(chan error, 1)
				go func() {
					_, wErr := tc.Write(payload128K)
					_ = tc.CloseWrite()
					writeErrCh <- wErr
				}()
				echoed, rErr := io.ReadAll(tc)
				wErr := <-writeErrCh
				if wErr != nil || rErr != nil || !bytes.Equal(echoed, payload128K) {
					mu.Lock()
					if firstStreamErr == nil {
						firstStreamErr = fmt.Errorf("TCP stream %d failed: wErr=%v rErr=%v len=%d", idx, wErr, rErr, len(echoed))
					}
					mu.Unlock()
				}
			}(sIdx)
		}
		wg.Wait()
		if firstStreamErr != nil {
			return firstStreamErr
		}

		// 3. Pump IPv6 UDP (10 pkts) + IPv6 TCP tc_l4 (64KB) through rate-limited rule 9301
		// (exercises coalesced 32-byte IPv6 bpf_csum_diff + JF_RULE_FLAG_RATE_LIMITED + TC EDT pacing!).
		uconn6, err := net.DialTimeout("udp6", "[fd00:211::1]:29301", 2*time.Second)
		if err != nil {
			return fmt.Errorf("UDPv6 dial: %w", err)
		}
		defer uconn6.Close()
		for i := 0; i < 10; i++ {
			msg := fmt.Sprintf("jf-live-udpv6-%02d", i)
			_ = uconn6.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := uconn6.Write([]byte(msg)); err != nil {
				return fmt.Errorf("UDPv6 write %d: %w", i, err)
			}
			n, err := uconn6.Read(buf)
			if err != nil || string(buf[:n]) != msg {
				return fmt.Errorf("UDPv6 echo %d failed: n=%d err=%v", i, n, err)
			}
		}
		conn6, err := net.DialTimeout("tcp6", "[fd00:211::1]:29301", 3*time.Second)
		if err != nil {
			return fmt.Errorf("TCPv6 dial: %w", err)
		}
		defer conn6.Close()
		_ = conn6.SetDeadline(time.Now().Add(8 * time.Second))
		tc6 := conn6.(*net.TCPConn)
		payload64K := payload128K[:64*1024]
		wErrCh6 := make(chan error, 1)
		go func() {
			_, wErr := tc6.Write(payload64K)
			_ = tc6.CloseWrite()
			wErrCh6 <- wErr
		}()
		echoed6, rErr6 := io.ReadAll(tc6)
		wErr6 := <-wErrCh6
		if wErr6 != nil || rErr6 != nil || !bytes.Equal(echoed6, payload64K) {
			return fmt.Errorf("TCPv6 64KB stream failed: wErr=%v rErr=%v len=%d", wErr6, rErr6, len(echoed6))
		}
		return nil
	}, clientErrCh)

	runInIsolatedNetNS(backendNSReady, func() error {
		<-backendStart
		lo, err := netlink.LinkByName("lo")
		if err == nil {
			_ = netlink.LinkSetUp(lo)
		}
		eth, err := netlink.LinkByName("b_eth0")
		if err != nil {
			return fmt.Errorf("backend LinkByName(b_eth0): %w", err)
		}
		addr, _ := netlink.ParseAddr("10.212.0.2/24")
		if err := netlink.AddrAdd(eth, addr); err != nil {
			return fmt.Errorf("backend AddrAdd: %w", err)
		}
		addr6, _ := netlink.ParseAddr("fd00:212::2/64")
		addr6.Flags = unix.IFA_F_NODAD
		_ = netlink.AddrAdd(eth, addr6)
		if err := netlink.LinkSetUp(eth); err != nil {
			return fmt.Errorf("backend LinkSetUp: %w", err)
		}
		if err := netlink.RouteAdd(&netlink.Route{
			LinkIndex: eth.Attrs().Index,
			Gw:        net.ParseIP("10.212.0.1"),
		}); err != nil {
			return fmt.Errorf("backend default route: %w", err)
		}
		_ = netlink.RouteAdd(&netlink.Route{
			LinkIndex: eth.Attrs().Index,
			Gw:        net.ParseIP("fd00:212::1"),
		})

		udpSrv, err := net.ListenPacket("udp4", "10.212.0.2:9300")
		if err != nil {
			return fmt.Errorf("backend UDP listen: %w", err)
		}
		defer udpSrv.Close()
		tcpSrv, err := net.Listen("tcp4", "10.212.0.2:9300")
		if err != nil {
			return fmt.Errorf("backend TCP listen: %w", err)
		}
		defer tcpSrv.Close()
		udpSrv6, err := net.ListenPacket("udp6", "[fd00:212::2]:9301")
		if err != nil {
			return fmt.Errorf("backend UDPv6 listen: %w", err)
		}
		defer udpSrv6.Close()
		tcpSrv6, err := net.Listen("tcp6", "[fd00:212::2]:9301")
		if err != nil {
			return fmt.Errorf("backend TCPv6 listen: %w", err)
		}
		defer tcpSrv6.Close()

		for _, srv := range []net.PacketConn{udpSrv, udpSrv6} {
			go func(pc net.PacketConn) {
				buf := make([]byte, 65535)
				for {
					n, raddr, err := pc.ReadFrom(buf)
					if err != nil {
						return
					}
					_, _ = pc.WriteTo(buf[:n], raddr)
				}
			}(srv)
		}
		for _, ln := range []net.Listener{tcpSrv, tcpSrv6} {
			go func(l net.Listener) {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					go func(conn net.Conn) {
						defer conn.Close()
						_, _ = io.Copy(conn, conn)
					}(c)
				}
			}(ln)
		}
		close(backendReady)
		<-backendStop
		return nil
	}, backendErrCh)

	clientNsFd := <-clientNSReady
	backendNsFd := <-backendNSReady
	if clientNsFd < 0 || backendNsFd < 0 {
		t.Fatalf("failed to create netns: client=%v backend=%v", clientNsFd, backendNsFd)
	}

	pinDir := filepath.Join("/sys/fs/bpf", "justforward_test_live_pkt")
	t.Setenv("JUSTFORWARD_BPF_PIN_PATH", pinDir)

	runInIsolatedNetNS(frontNSReady, func() error {
		defer func() {
			stopJustForwardEBPFManager(false)
			_ = removeBPFPinnedMaps(pinDir)
		}()
		if lo, err := netlink.LinkByName("lo"); err == nil {
			_ = netlink.LinkSetUp(lo)
		}
		vIn := &netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: "eth_in"},
			PeerName:  "c_eth0",
		}
		if err := netlink.LinkAdd(vIn); err != nil {
			return fmt.Errorf("add veth eth_in: %w", err)
		}
		peerC, err := netlink.LinkByName("c_eth0")
		if err != nil {
			return err
		}
		if err := netlink.LinkSetNsFd(peerC, clientNsFd); err != nil {
			return fmt.Errorf("move c_eth0 to client ns: %w", err)
		}
		vIx := &netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: "eth_ix"},
			PeerName:  "b_eth0",
		}
		if err := netlink.LinkAdd(vIx); err != nil {
			return fmt.Errorf("add veth eth_ix: %w", err)
		}
		peerB, err := netlink.LinkByName("b_eth0")
		if err != nil {
			return err
		}
		if err := netlink.LinkSetNsFd(peerB, backendNsFd); err != nil {
			return fmt.Errorf("move b_eth0 to backend ns: %w", err)
		}

		ethIn, _ := netlink.LinkByName("eth_in")
		ethIx, _ := netlink.LinkByName("eth_ix")
		aIn, _ := netlink.ParseAddr("10.211.0.1/24")
		aIx, _ := netlink.ParseAddr("10.212.0.1/24")
		aIn6, _ := netlink.ParseAddr("fd00:211::1/64")
		aIn6.Flags = unix.IFA_F_NODAD
		aIx6, _ := netlink.ParseAddr("fd00:212::1/64")
		aIx6.Flags = unix.IFA_F_NODAD
		_ = netlink.AddrAdd(ethIn, aIn)
		_ = netlink.AddrAdd(ethIx, aIx)
		_ = netlink.AddrAdd(ethIn, aIn6)
		_ = netlink.AddrAdd(ethIx, aIx6)
		_ = netlink.LinkSetUp(ethIn)
		_ = netlink.LinkSetUp(ethIx)

		// Start backend listeners before loading rules.
		close(backendStart)
		<-backendReady

		spec := PortForwardSpec{
			RuleID:             9300,
			Tool:               "justforward",
			Protocol:           "both",
			ListenPort:         29300,
			TargetHost:         "10.212.0.2",
			TargetPort:         9300,
			JustForwardTCPMode: "tc_l4",
			RateLimitMbps:      0,
		}
		if err := applyJustForwardForward(spec); err != nil {
			return fmt.Errorf("front applyJustForwardForward IPv4: %w", err)
		}
		specV6 := PortForwardSpec{
			RuleID:             9301,
			Tool:               "justforward",
			Protocol:           "both",
			ListenPort:         29301,
			TargetHost:         "fd00:212::2",
			TargetPort:         9301,
			JustForwardTCPMode: "tc_l4",
			RateLimitMbps:      100,
		}
		if err := applyJustForwardForward(specV6); err != nil {
			return fmt.Errorf("front applyJustForwardForward IPv6 rate-limited: %w", err)
		}

		// Launch client traffic and wait for completion.
		clientStart <- clientNsFd
		if err := <-clientErrCh; err != nil {
			close(backendStop)
			return err
		}
		close(backendStop)

		// Verify bidirectional FIB+MAC cache populated inside jf_nat_fwd_map and jf_nat_rev_map!
		jfEBPFManager.mu.Lock()
		fwdMap := jfEBPFManager.coll.Maps["jf_nat_fwd_map"]
		revMap := jfEBPFManager.coll.Maps["jf_nat_rev_map"]
		var fwdCached, revCached int
		var fk jfBPFNatFwdKey
		var fv jfBPFNatFwdVal
		for it := fwdMap.Iterate(); it.Next(&fk, &fv); {
			if fv.RuleID == 9300 && fv.FibValid == 1 && fv.FibOutIfindex != 0 && (fv.FibMacs[0]|fv.FibMacs[1]|fv.FibMacs[2]) != 0 {
				fwdCached++
			}
		}
		var rk jfBPFNatRevKey
		var rv jfBPFNatRevVal
		for it := revMap.Iterate(); it.Next(&rk, &rv); {
			if rv.RuleID == 9300 && rv.FibValid == 1 && rv.FibOutIfindex != 0 && (rv.FibMacs[0]|rv.FibMacs[1]|rv.FibMacs[2]) != 0 {
				revCached++
			}
		}
		jfEBPFManager.mu.Unlock()
		if fwdCached == 0 || revCached == 0 {
			return fmt.Errorf("expected populated FIB+MAC cache in both directions, got fwdCached=%d revCached=%d", fwdCached, revCached)
		}

		snaps := justforwardNativeTrafficSnapshot([]localRuleState{
			{RuleID: 9300, Port: "29300", ForwardType: "justforward"},
			{RuleID: 9301, Port: "29301", ForwardType: "justforward"},
		})
		s, ok := snaps["29300"]
		if !ok || s.counters.In < 512*1024 || s.counters.Out < 512*1024 {
			return fmt.Errorf("expected >=512KB bidirectional IPv4 accounting in jf_stats_map, got %+v (ok=%v)", s, ok)
		}
		s6, ok6 := snaps["29301"]
		if !ok6 || s6.counters.In < 64*1024 || s6.counters.Out < 64*1024 {
			return fmt.Errorf("expected >=64KB bidirectional IPv6+EDT accounting in jf_stats_map, got %+v (ok=%v)", s6, ok6)
		}
		return nil
	}, frontDone)

	if fd := <-frontNSReady; fd < 0 {
		t.Fatal("failed to create front netns")
	}
	if err := <-frontDone; err != nil {
		t.Fatalf("live dual-NIC TC-BPF FullNAT packet-plane test failed: %v", err)
	}
	if err := <-backendErrCh; err != nil {
		t.Fatalf("backend netns error: %v", err)
	}
}

// TestLinuxKernelJustForwardTwoHopTunnelLivePacketPlane spins up 4 isolated Linux network namespaces
// modeling the real production topology:
//
//	client (10.230.0.2) -> entry dual-NIC (10.230.0.1 / 10.231.0.1, JustForward TC-BPF)
//	                    -> exit  dual-NIC (10.231.0.2 / 10.232.0.1, JustForward TC-BPF)
//	                    -> landing        (10.232.0.2:8388, SS2022-like random binary TCP+UDP echo)
//
// Verifies end-to-end 2-hop TCP (4 x 128 KiB = 512 KiB) + UDP (50 packets) integrity with zero drops.
func TestLinuxKernelJustForwardTwoHopTunnelLivePacketPlane(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_BPF/CAP_NET_ADMIN for live 2-hop netns verification")
	}
	capRes := probeJustForwardCapability()
	if !capRes.Supported {
		t.Skipf("host kernel/environment unsupported: %s", capRes.Reason)
	}

	clientNSReady := make(chan int, 1)
	clientStart := make(chan int, 1)
	clientErrCh := make(chan error, 1)

	exitNSReady := make(chan int, 1)
	exitStart := make(chan struct{})
	exitReady := make(chan struct{})
	exitStop := make(chan struct{})
	exitErrCh := make(chan error, 1)

	landingNSReady := make(chan int, 1)
	landingStart := make(chan struct{})
	landingReady := make(chan struct{})
	landingStop := make(chan struct{})
	landingErrCh := make(chan error, 1)

	entryNSReady := make(chan int, 1)
	entryDone := make(chan error, 1)

	applyInMgr := func(mgr *justforwardEBPFManager, spec PortForwardSpec) error {
		backends, addrs, routeIfaces, err := mgr.resolveEndpointsForSpec(t.Context(), spec)
		if err != nil {
			return err
		}
		mgr.mu.Lock()
		defer mgr.mu.Unlock()
		if err := mgr.ensureLoadedLocked(); err != nil {
			return err
		}
		active := &justforwardActiveRule{spec: spec}
		mgr.rules[spec.RuleID] = active
		if err := mgr.writeRuleMapsLocked(active, backends, addrs, routeIfaces, false); err != nil {
			return err
		}
		mgr.syncLocalPortsBitmapLocked()
		mgr.syncActivePortsBitmapLocked()
		return nil
	}
	stopMgr := func(mgr *justforwardEBPFManager) {
		mgr.mu.Lock()
		defer mgr.mu.Unlock()
		mgr.stopping.Store(true)
		if mgr.bgCancel != nil {
			mgr.bgCancel()
		}
		if mgr.stopCh != nil {
			close(mgr.stopCh)
			mgr.stopCh = nil
		}
		if mgr.coll != nil {
			mgr.coll.Close()
			mgr.coll = nil
		}
		mgr.loaded = false
		_ = removeBPFPinnedMaps(mgr.pinDir())
	}

	runInIsolatedNetNS(landingNSReady, func() error {
		<-landingStart
		if lo, err := netlink.LinkByName("lo"); err == nil {
			_ = netlink.LinkSetUp(lo)
		}
		eth, err := netlink.LinkByName("l_eth0")
		if err != nil {
			return fmt.Errorf("landing l_eth0: %w", err)
		}
		a, _ := netlink.ParseAddr("10.232.0.2/24")
		if err := netlink.AddrAdd(eth, a); err != nil {
			return err
		}
		if err := netlink.LinkSetUp(eth); err != nil {
			return err
		}
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: eth.Attrs().Index, Gw: net.ParseIP("10.232.0.1")}); err != nil {
			return err
		}
		udpSrv, err := net.ListenPacket("udp4", "10.232.0.2:8388")
		if err != nil {
			return err
		}
		defer udpSrv.Close()
		tcpSrv, err := net.Listen("tcp4", "10.232.0.2:8388")
		if err != nil {
			return err
		}
		defer tcpSrv.Close()
		go func() {
			buf := make([]byte, 65535)
			for {
				n, raddr, rerr := udpSrv.ReadFrom(buf)
				if rerr != nil {
					return
				}
				_, _ = udpSrv.WriteTo(buf[:n], raddr)
			}
		}()
		go func() {
			for {
				c, aerr := tcpSrv.Accept()
				if aerr != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_, _ = io.Copy(conn, conn)
				}(c)
			}
		}()
		close(landingReady)
		<-landingStop
		return nil
	}, landingErrCh)

	runInIsolatedNetNS(clientNSReady, func() error {
		myNsFd := <-clientStart
		if lo, err := netlink.LinkByName("lo"); err == nil {
			_ = netlink.LinkSetUp(lo)
		}
		eth, err := netlink.LinkByName("c2_eth0")
		if err != nil {
			return fmt.Errorf("client c2_eth0: %w", err)
		}
		a, _ := netlink.ParseAddr("10.230.0.2/24")
		if err := netlink.AddrAdd(eth, a); err != nil {
			return err
		}
		if err := netlink.LinkSetUp(eth); err != nil {
			return err
		}
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: eth.Attrs().Index, Gw: net.ParseIP("10.230.0.1")}); err != nil {
			return err
		}

		// High-entropy payload mimicking Shadowsocks 2022-blake3-aes-128-gcm traffic.
		payload := make([]byte, 128*1024)
		var state uint32 = 0x9e3779b9
		for i := range payload {
			state ^= state << 13
			state ^= state >> 17
			state ^= state << 5
			payload[i] = byte(state)
		}

		// 1. 50 random-entropy UDP packets across 2 hops (Client -> Entry -> Exit -> Landing).
		uconn, err := net.DialTimeout("udp4", "10.230.0.1:28388", 2*time.Second)
		if err != nil {
			return fmt.Errorf("2hop UDP dial: %w", err)
		}
		defer uconn.Close()
		rbuf := make([]byte, 2048)
		for i := 0; i < 50; i++ {
			pkt := payload[i*16 : i*16+256]
			_ = uconn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := uconn.Write(pkt); err != nil {
				return fmt.Errorf("2hop UDP write %d: %w", i, err)
			}
			n, err := uconn.Read(rbuf)
			if err != nil || !bytes.Equal(rbuf[:n], pkt) {
				return fmt.Errorf("2hop UDP echo mismatch at %d: n=%d err=%v", i, n, err)
			}
		}

		// 2. 4 concurrent 128 KiB random-entropy TCP streams (512 KiB total) across 2 hops.
		var wg sync.WaitGroup
		var mu sync.Mutex
		var firstErr error
		for s := 0; s < 4; s++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				runtime.LockOSThread()
				if err := unix.Setns(myNsFd, unix.CLONE_NEWNET); err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
					return
				}
				conn, err := net.DialTimeout("tcp4", "10.230.0.1:28388", 3*time.Second)
				if err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = fmt.Errorf("2hop TCP stream %d dial: %w", idx, err)
					}
					mu.Unlock()
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				tc := conn.(*net.TCPConn)
				wCh := make(chan error, 1)
				go func() {
					_, we := tc.Write(payload)
					_ = tc.CloseWrite()
					wCh <- we
				}()
				got, re := io.ReadAll(tc)
				we := <-wCh
				if we != nil || re != nil || !bytes.Equal(got, payload) {
					mu.Lock()
					if firstErr == nil {
						firstErr = fmt.Errorf("2hop TCP stream %d mismatch: wErr=%v rErr=%v len=%d", idx, we, re, len(got))
					}
					mu.Unlock()
				}
			}(s)
		}
		wg.Wait()
		return firstErr
	}, clientErrCh)

	landingNsFd := <-landingNSReady
	clientNsFd := <-clientNSReady
	if landingNsFd < 0 || clientNsFd < 0 {
		t.Fatalf("failed to create landing/client netns")
	}

	exitPinDir := filepath.Join("/sys/fs/bpf", "justforward_test_2hop_exit")
	entryPinDir := filepath.Join("/sys/fs/bpf", "justforward_test_2hop_entry")

	runInIsolatedNetNS(exitNSReady, func() error {
		<-exitStart
		exitMgr := &justforwardEBPFManager{
			pinRoot:           exitPinDir,
			attachedIfaces:    map[int]string{},
			xdpAttachedIfaces: map[int]string{},
			explicitIfaces:    map[string]bool{},
			rules:             map[int]*justforwardActiveRule{},
		}
		defer stopMgr(exitMgr)

		if lo, err := netlink.LinkByName("lo"); err == nil {
			_ = netlink.LinkSetUp(lo)
		}
		xIn, err := netlink.LinkByName("x_in")
		if err != nil {
			return fmt.Errorf("exit x_in: %w", err)
		}
		vOut := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "x_out"}, PeerName: "l_eth0"}
		if err := netlink.LinkAdd(vOut); err != nil {
			return fmt.Errorf("exit add x_out: %w", err)
		}
		peerL, err := netlink.LinkByName("l_eth0")
		if err != nil {
			return err
		}
		if err := netlink.LinkSetNsFd(peerL, landingNsFd); err != nil {
			return err
		}
		xOut, _ := netlink.LinkByName("x_out")
		aIn, _ := netlink.ParseAddr("10.231.0.2/24")
		aOut, _ := netlink.ParseAddr("10.232.0.1/24")
		_ = netlink.AddrAdd(xIn, aIn)
		_ = netlink.AddrAdd(xOut, aOut)
		_ = netlink.LinkSetUp(xIn)
		_ = netlink.LinkSetUp(xOut)

		close(landingStart)
		<-landingReady

		exitRuleID := jfExitRuleIDBit | 9400
		if err := applyInMgr(exitMgr, PortForwardSpec{
			RuleID:             exitRuleID,
			Tool:               "justforward",
			Protocol:           "both",
			ListenPort:         38388,
			TargetHost:         "10.232.0.2",
			TargetPort:         8388,
			JustForwardTCPMode: "tc_l4",
		}); err != nil {
			return fmt.Errorf("exit applyInMgr: %w", err)
		}
		close(exitReady)
		<-exitStop
		return nil
	}, exitErrCh)

	exitNsFd := <-exitNSReady
	if exitNsFd < 0 {
		t.Fatal("failed to create exit netns")
	}

	runInIsolatedNetNS(entryNSReady, func() error {
		entryMgr := &justforwardEBPFManager{
			pinRoot:           entryPinDir,
			attachedIfaces:    map[int]string{},
			xdpAttachedIfaces: map[int]string{},
			explicitIfaces:    map[string]bool{},
			rules:             map[int]*justforwardActiveRule{},
		}
		defer stopMgr(entryMgr)

		if lo, err := netlink.LinkByName("lo"); err == nil {
			_ = netlink.LinkSetUp(lo)
		}
		vIn := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "e_in"}, PeerName: "c2_eth0"}
		if err := netlink.LinkAdd(vIn); err != nil {
			return err
		}
		peerC, _ := netlink.LinkByName("c2_eth0")
		if err := netlink.LinkSetNsFd(peerC, clientNsFd); err != nil {
			return err
		}
		vOut := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "e_out"}, PeerName: "x_in"}
		if err := netlink.LinkAdd(vOut); err != nil {
			return err
		}
		peerX, _ := netlink.LinkByName("x_in")
		if err := netlink.LinkSetNsFd(peerX, exitNsFd); err != nil {
			return err
		}
		eIn, _ := netlink.LinkByName("e_in")
		eOut, _ := netlink.LinkByName("e_out")
		aIn, _ := netlink.ParseAddr("10.230.0.1/24")
		aOut, _ := netlink.ParseAddr("10.231.0.1/24")
		_ = netlink.AddrAdd(eIn, aIn)
		_ = netlink.AddrAdd(eOut, aOut)
		_ = netlink.LinkSetUp(eIn)
		_ = netlink.LinkSetUp(eOut)

		close(exitStart)
		<-exitReady

		if err := applyInMgr(entryMgr, PortForwardSpec{
			RuleID:             9400,
			Tool:               "justforward",
			Protocol:           "both",
			ListenPort:         28388,
			TargetHost:         "10.231.0.2",
			TargetPort:         38388,
			JustForwardTCPMode: "tc_l4",
		}); err != nil {
			close(exitStop)
			close(landingStop)
			return fmt.Errorf("entry applyInMgr: %w", err)
		}

		clientStart <- clientNsFd
		err := <-clientErrCh
		close(exitStop)
		close(landingStop)
		return err
	}, entryDone)

	if fd := <-entryNSReady; fd < 0 {
		t.Fatal("failed to create entry netns")
	}
	if err := <-entryDone; err != nil {
		t.Fatalf("2-hop JustForward tunnel live packet-plane failed: %v", err)
	}
	if err := <-exitErrCh; err != nil {
		t.Fatalf("exit netns error: %v", err)
	}
	if err := <-landingErrCh; err != nil {
		t.Fatalf("landing netns error: %v", err)
	}
}

// TestLinuxKernelJustForwardStaleXDPDetachOnUpgrade simulates upgrading from v0.0.8
// (which unconditionally attached jf_xdp_udp_ingress on NICs) to v0.0.9 (where XDP is opt-in)
// and verifies attachInterfaceXDPLocked cleanly detaches stale jf_xdp* programs.
func TestLinuxKernelJustForwardStaleXDPDetachOnUpgrade(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_BPF/CAP_NET_ADMIN for live XDP detach verification")
	}
	capRes := probeJustForwardCapability()
	if !capRes.Supported {
		t.Skipf("host kernel/environment unsupported: %s", capRes.Reason)
	}

	t.Setenv("JUSTFORWARD_ENABLE_XDP", "")
	nsReady := make(chan int, 1)
	nsDone := make(chan error, 1)
	pinDir := filepath.Join("/sys/fs/bpf", "justforward_test_xdp_upgrade")

	runInIsolatedNetNS(nsReady, func() error {
		mgr := &justforwardEBPFManager{
			pinRoot:           pinDir,
			attachedIfaces:    map[int]string{},
			xdpAttachedIfaces: map[int]string{},
			explicitIfaces:    map[string]bool{},
			rules:             map[int]*justforwardActiveRule{},
		}
		defer func() {
			mgr.mu.Lock()
			mgr.stopping.Store(true)
			if mgr.bgCancel != nil {
				mgr.bgCancel()
			}
			if mgr.stopCh != nil {
				close(mgr.stopCh)
			}
			if mgr.coll != nil {
				mgr.coll.Close()
			}
			mgr.mu.Unlock()
			_ = removeBPFPinnedMaps(pinDir)
		}()

		if lo, err := netlink.LinkByName("lo"); err == nil {
			_ = netlink.LinkSetUp(lo)
		}
		dummy := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth_upg0"}}
		if err := netlink.LinkAdd(dummy); err != nil {
			return fmt.Errorf("add dummy eth_upg0: %w", err)
		}
		l, err := netlink.LinkByName("eth_upg0")
		if err != nil {
			return err
		}
		_ = netlink.LinkSetUp(l)

		mgr.mu.Lock()
		if err := mgr.ensureLoadedLocked(); err != nil {
			mgr.mu.Unlock()
			return fmt.Errorf("ensureLoadedLocked: %w", err)
		}
		xdpProg := mgr.coll.Programs["jf_xdp_udp_ingress"]
		if xdpProg == nil {
			mgr.mu.Unlock()
			return fmt.Errorf("missing jf_xdp_udp_ingress")
		}
		// Simulate v0.0.8 having left jf_xdp_udp_ingress attached on the NIC.
		if err := netlink.LinkSetXdpFdWithFlags(l, xdpProg.FD(), 0); err != nil {
			mgr.mu.Unlock()
			return fmt.Errorf("simulate v0.0.8 XDP attach: %w", err)
		}
		lBefore, err := netlink.LinkByName("eth_upg0")
		if err != nil || lBefore.Attrs().Xdp == nil || !lBefore.Attrs().Xdp.Attached {
			mgr.mu.Unlock()
			return fmt.Errorf("expected XDP attached before v0.0.9 reconciliation, err=%v", err)
		}

		// Now run v0.0.9 attachInterfaceXDPLocked with JUSTFORWARD_ENABLE_XDP unset -> MUST detach stale jf_xdp*.
		mgr.attachInterfaceXDPLocked(lBefore)
		mgr.mu.Unlock()

		lAfter, err := netlink.LinkByName("eth_upg0")
		if err != nil {
			return err
		}
		if lAfter.Attrs().Xdp != nil && lAfter.Attrs().Xdp.Attached {
			return fmt.Errorf("stale v0.0.8 jf_xdp program remained attached after upgrade (progId=%d)", lAfter.Attrs().Xdp.ProgId)
		}
		return nil
	}, nsDone)

	if fd := <-nsReady; fd < 0 {
		t.Fatal("failed to create netns")
	}
	if err := <-nsDone; err != nil {
		t.Fatalf("stale XDP detach test failed: %v", err)
	}
}

// TestLinuxKernelJustForwardDualNICPacketPlaneHelper is invoked by scripts/test-justforward-ebpf-linux.sh
// inside front_ns when JF_NETNS_LIVE_DAEMON=1 to keep TC-BPF maps attached while real UDP & TCP packets
// traverse client_ns -> front_ns (dual-NIC FullNAT round_robin) -> exit_ns (2 backends).
func TestLinuxKernelJustForwardDualNICPacketPlaneHelper(t *testing.T) {
	if os.Getenv("JF_NETNS_LIVE_DAEMON") != "1" {
		t.Skip("set JF_NETNS_LIVE_DAEMON=1 inside a dual-NIC netns to run live packet traversal")
	}
	readyFile := os.Getenv("JF_NETNS_READY_FILE")
	stopFile := os.Getenv("JF_NETNS_STOP_FILE")
	statsFile := os.Getenv("JF_NETNS_STATS_FILE")
	pinDir := filepath.Join("/sys/fs/bpf", "justforward_netns_live")
	t.Setenv("JUSTFORWARD_BPF_PIN_PATH", pinDir)
	defer func() {
		stopJustForwardEBPFManager(false)
		_ = removeBPFPinnedMaps(pinDir)
	}()

	spec := PortForwardSpec{
		RuleID:             9100,
		Tool:               "justforward",
		Protocol:           "both",
		ListenPort:         29100,
		TargetHost:         "10.202.0.2",
		TargetPort:         9100,
		ExtraRemotes:       []string{"10.202.0.3:9100"},
		Balance:            "round_robin",
		JustForwardTCPMode: "tc_l4",
		RateLimitMbps:      0,
	}
	if err := applyJustForwardForward(spec); err != nil {
		t.Fatalf("applyJustForwardForward in front_ns failed: %v", err)
	}
	if readyFile != "" {
		_ = os.WriteFile(readyFile, []byte("ready\n"), 0644)
	}
	// Wait until harness signals completion via stopFile (max 30s).
	for i := 0; i < 600; i++ {
		if stopFile != "" {
			if _, err := os.Stat(stopFile); err == nil {
				break
			}
		}
		_, _ = os.Stat("/proc/self")
		select {
		case <-jfEBPFManager.stopCh:
			return
		default:
		}
		// 50ms sleep without importing time directly in loop: wait, let's import time cleanly.
		sleep50ms()
	}
	snaps := justforwardNativeTrafficSnapshot([]localRuleState{{RuleID: 9100, Port: "29100", ForwardType: "justforward"}})
	if statsFile != "" {
		if s, ok := snaps["29100"]; ok {
			_ = os.WriteFile(statsFile, []byte(fmtStatsLine(s.counters.In, s.counters.Out)), 0644)
		}
	}
}
